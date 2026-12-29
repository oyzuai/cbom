const { KeyEncapsulation, Signature } = require('liboqs-node');
new KeyEncapsulation('Kyber512');
new Signature('SPHINCS+-SHA2-128s-simple');
crypto.subtle.generateKey({name: 'ML-DSA-44'}, false, ['sign']);
