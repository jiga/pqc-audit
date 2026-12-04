use rsa::RsaPrivateKey;

pub fn keys() {
    let mut rng = rand::thread_rng();
    let _k = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let _s = p256::ecdsa::SigningKey::random(&mut rng);
    let _e = x25519_dalek::EphemeralSecret::random_from_rng(&mut rng);
}
