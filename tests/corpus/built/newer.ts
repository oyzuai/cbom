import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { slh_dsa_shake_128f } from '@noble/post-quantum/slh-dsa.js';
import { generateKeyPair } from 'jose';
ml_kem768_x25519.keygen();
slh_dsa_shake_128f.keygen();
generateKeyPair('ML-DSA-65');
