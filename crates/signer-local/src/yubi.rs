//! [YubiHSM2](yubihsm) signer implementation.

use super::LocalSigner;
use alloy_signer::utils::raw_public_key_to_address;
use k256::ecdsa::{signature::hazmat::PrehashSigner, Error, RecoveryId, Signature};
use yubihsm::ecdsa::Secp256k1;
use yubihsm::{
    asymmetric::Algorithm::EcK256, ecdsa::Signer as YubiSigner, object, object::Label, Capability,
    Client, Connector, Credentials, Domain,
};

/// Adapts the YubiHSM 0.42 signer to the current signature traits.
pub struct YubiCredential(pub YubiSigner<Secp256k1>);

impl std::fmt::Debug for YubiCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YubiCredential").finish_non_exhaustive()
    }
}

impl PrehashSigner<(Signature, RecoveryId)> for YubiCredential {
    fn sign_prehash(&self, prehash: &[u8]) -> Result<(Signature, RecoveryId), Error> {
        // The HSM still performs the signing. Only public signature bytes cross versions.
        use yubihsm::ecdsa::signature::hazmat::PrehashSigner as _;
        let (sig, id): (yubihsm::ecdsa::Signature<Secp256k1>, _) =
            self.0.sign_prehash(prehash).map_err(Error::from_source)?;
        let sig = Signature::from_slice(&sig.to_bytes())?;
        let id = RecoveryId::from_byte(id.to_byte()).ok_or_else(Error::new)?;
        Ok((sig, id))
    }
}

impl LocalSigner<YubiCredential> {
    /// Connects to a yubi key's ECDSA account at the provided id
    pub fn connect(connector: Connector, credentials: Credentials, id: object::Id) -> Self {
        let client = Client::open(connector, credentials, true).unwrap();
        let signer = YubiSigner::create(client, id).unwrap();
        signer.into()
    }

    /// Creates a new random ECDSA keypair on the yubi at the provided id
    pub fn new(
        connector: Connector,
        credentials: Credentials,
        id: object::Id,
        label: Label,
        domain: Domain,
    ) -> Self {
        let client = Client::open(connector, credentials, true).unwrap();
        let id = client
            .generate_asymmetric_key(id, label, domain, Capability::SIGN_ECDSA, EcK256)
            .unwrap();
        let signer = YubiSigner::create(client, id).unwrap();
        signer.into()
    }

    /// Uploads the provided keypair on the yubi at the provided id
    pub fn from_key(
        connector: Connector,
        credentials: Credentials,
        id: object::Id,
        label: Label,
        domain: Domain,
        key: impl Into<Vec<u8>>,
    ) -> Self {
        let client = Client::open(connector, credentials, true).unwrap();
        let id = client
            .put_asymmetric_key(id, label, domain, Capability::SIGN_ECDSA, EcK256, key)
            .unwrap();
        let signer = YubiSigner::create(client, id).unwrap();
        signer.into()
    }
}

impl From<YubiSigner<Secp256k1>> for LocalSigner<YubiCredential> {
    fn from(credential: YubiSigner<Secp256k1>) -> Self {
        let pubkey = credential.as_ref().to_encoded_point(false);
        let bytes = pubkey.as_bytes();
        debug_assert_eq!(bytes[0], 0x04);
        let address = raw_public_key_to_address(&bytes[1..]);
        Self::new_with_credential(YubiCredential(credential), address, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SignerSync;
    use alloy_primitives::{address, hex};

    #[test]
    fn from_key() {
        let key = hex::decode("2d8c44dc2dd2f0bea410e342885379192381e82d855b1b112f9b55544f1e0900")
            .unwrap();

        let connector = yubihsm::Connector::mockhsm();
        let signer = LocalSigner::from_key(
            connector,
            Credentials::default(),
            0,
            Label::from_bytes(&[]).unwrap(),
            Domain::at(1).unwrap(),
            key,
        );

        let msg = "Some data";
        let sig = signer.sign_message_sync(msg.as_bytes()).unwrap();
        assert_eq!(sig.recover_address_from_msg(msg).unwrap(), signer.address());
        assert_eq!(signer.address(), address!("2DE2C386082Cff9b28D62E60983856CE1139eC49"));
    }

    #[test]
    fn new_key() {
        let connector = yubihsm::Connector::mockhsm();
        let signer = LocalSigner::<YubiCredential>::new(
            connector,
            Credentials::default(),
            0,
            Label::from_bytes(&[]).unwrap(),
            Domain::at(1).unwrap(),
        );

        let msg = "Some data";
        let sig = signer.sign_message_sync(msg.as_bytes()).unwrap();
        assert_eq!(sig.recover_address_from_msg(msg).unwrap(), signer.address());
    }
}
