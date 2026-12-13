// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_cose::containers::{
    ContainerError, ContainerErrorReason, ContainerSigner, CryptoVerificationKey,
    SignatureEncoding, SigningInput, SigningMode, VerificationKey,
};
use reallyme_cose::Algorithm;
use reallyme_crypto::dispatch;
use zeroize::Zeroizing;

// The COSE provider port borrows the protected key for one operation, so
// neither the private key nor a serialized handle enters the request.
pub(crate) struct MessageSigner<'a> {
    pub(crate) algorithm: Algorithm,
    pub(crate) private: &'a [u8],
    pub(crate) key: CryptoVerificationKey,
}

impl ContainerSigner for MessageSigner<'_> {
    fn verification_key(&self) -> &dyn VerificationKey {
        &self.key
    }

    fn input_mode(&self) -> SigningMode {
        SigningMode::Message
    }

    fn signature_encoding(&self) -> SignatureEncoding {
        if self.algorithm == Algorithm::Ed25519 {
            SignatureEncoding::EdDsa
        } else {
            SignatureEncoding::EcdsaDer
        }
    }

    fn sign(&self, input: SigningInput<'_>) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
        let SigningInput::Message(message) = input else {
            return Err(ContainerErrorReason::SigningInput.into());
        };
        dispatch::sign(self.algorithm, self.private, message)
            .map(Zeroizing::new)
            .map_err(|_| ContainerErrorReason::Backend.into())
    }
}
