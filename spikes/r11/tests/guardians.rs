use spike_r11_guardian_recovery::{
    enrol, recover, Attempt, Error, Guardian, GuardianSetup, HpkeKeys, MockController, RootKey,
};

const ACCOUNT: &str = "CA_TEST_ACCOUNT";
const ATTEMPT: u64 = 7;

/// Owner enrols three mock guardians, 2-of-3.
fn setup() -> (RootKey, GuardianSetup, Vec<Guardian>) {
    let root = RootKey::generate();
    let mut guardians: Vec<Guardian> = (0..3).map(Guardian::new).collect();
    let pks: Vec<&[u8]> = guardians.iter().map(|g| g.keys.public.as_slice()).collect();
    let s = enrol(ACCOUNT, &root, &pks, 2).unwrap();
    for (g, sealed) in guardians.iter_mut().zip(&s.sealed_for_guardians) {
        g.held = Some(sealed.clone());
    }
    (root, s, guardians)
}

/// The owner lost their passkey; a new device opened a Perch recovery
/// attempt naming its ephemeral key, guardians approved it, and the
/// timelock has passed.
fn authorized_attempt(device: &HpkeKeys) -> MockController {
    let mut c = MockController {
        now: 1_000,
        ..Default::default()
    };
    c.attempts.insert(
        ATTEMPT,
        Attempt {
            account: ACCOUNT.into(),
            authorized: true,
            executable_after: 900,
            device_key_digest: device.digest(),
        },
    );
    c
}

#[test]
fn each_guardian_can_check_its_share_at_enrolment() {
    let (_, s, guardians) = setup();
    assert!(guardians.iter().all(|g| g.check_enrolment(&s)));
}

#[test]
fn any_two_of_three_recover_the_root_key() {
    let (root, s, g) = setup();
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        let device = HpkeKeys::generate();
        let c = authorized_attempt(&device);
        let released = vec![
            g[a].release(&c, ATTEMPT, &device.public).unwrap(),
            g[b].release(&c, ATTEMPT, &device.public).unwrap(),
        ];
        assert_eq!(recover(&device, &s, ATTEMPT, &released).unwrap(), root);
    }
}

#[test]
fn one_guardian_is_not_enough() {
    let (_, s, g) = setup();
    let device = HpkeKeys::generate();
    let c = authorized_attempt(&device);
    let released = vec![g[1].release(&c, ATTEMPT, &device.public).unwrap()];
    assert_eq!(
        recover(&device, &s, ATTEMPT, &released),
        Err(Error::NotEnoughShares {
            valid: 1,
            threshold: 2
        })
    );
}

#[test]
fn a_cheating_guardian_is_caught_and_the_others_still_recover() {
    let (root, s, g) = setup();
    let device = HpkeKeys::generate();
    let c = authorized_attempt(&device);
    let bad = g[0].release_corrupted(ATTEMPT, &device.public, ACCOUNT);

    // Bad share plus one good one: the bad one fails Pedersen verification,
    // so recovery reports too few shares rather than unwrapping garbage.
    let released = vec![
        bad.clone(),
        g[1].release(&c, ATTEMPT, &device.public).unwrap(),
    ];
    assert_eq!(
        recover(&device, &s, ATTEMPT, &released),
        Err(Error::NotEnoughShares {
            valid: 1,
            threshold: 2
        })
    );

    // With the third guardian it goes through.
    let released = vec![
        bad,
        g[1].release(&c, ATTEMPT, &device.public).unwrap(),
        g[2].release(&c, ATTEMPT, &device.public).unwrap(),
    ];
    assert_eq!(recover(&device, &s, ATTEMPT, &released).unwrap(), root);
}

#[test]
fn guardians_refuse_until_the_attempt_is_authorized_and_timelocked() {
    let (_, _, g) = setup();
    let device = HpkeKeys::generate();

    let mut c = authorized_attempt(&device);
    c.attempts.get_mut(&ATTEMPT).unwrap().authorized = false;
    assert_eq!(
        g[0].release(&c, ATTEMPT, &device.public),
        Err(Error::NotAuthorized)
    );

    let mut c = authorized_attempt(&device);
    c.now = 899;
    assert_eq!(
        g[0].release(&c, ATTEMPT, &device.public),
        Err(Error::NotAuthorized)
    );

    let c = authorized_attempt(&device);
    assert_eq!(
        g[0].release(&c, ATTEMPT + 1, &device.public),
        Err(Error::NotAuthorized)
    );
}

#[test]
fn guardians_release_only_to_the_device_the_attempt_names() {
    let (_, s, g) = setup();
    let device = HpkeKeys::generate();
    let thief = HpkeKeys::generate();
    let c = authorized_attempt(&device);
    assert_eq!(
        g[0].release(&c, ATTEMPT, &thief.public),
        Err(Error::WrongDevice)
    );

    // Shares released to the right device do not open on another.
    let released = vec![
        g[0].release(&c, ATTEMPT, &device.public).unwrap(),
        g[1].release(&c, ATTEMPT, &device.public).unwrap(),
    ];
    assert!(recover(&thief, &s, ATTEMPT, &released).is_err());
}

#[test]
fn a_guardian_cannot_open_another_guardians_bundle() {
    let (_, s, mut g) = setup();
    g[0].held = Some(s.sealed_for_guardians[1].clone());
    assert!(!g[0].check_enrolment(&s));
}

#[test]
fn published_material_sizes() {
    let (_, s, _) = setup();
    // [g, h, C0, C1] as compressed P-256 points.
    assert_eq!(s.verifiers.len(), 4);
    assert_eq!(s.verifier_bytes(), 4 * 33);
    // X-Wing enc (1120) + 96-byte bundle + 16-byte tag.
    assert!(s
        .sealed_for_guardians
        .iter()
        .all(|b| b.len() == 1120 + 96 + 16));
}
