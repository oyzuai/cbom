// The four rotations of a ChaCha quarter round and its constant words.
const c = [1634760805, 857760878, 2036477234, 1797285236];
function q(a,b,c,d) {
    a+=b; d^=a; d=d<<16|d>>>16;
    c+=d; b^=c; b=b<<12|b>>>20;
    a+=b; d^=a; d=d<<8|d>>>24;
    c+=d; b^=c; b=b<<7|b>>>25;
    return a^b^c^d;
}
// The Salsa constant written as bytes, and the rotations of its quarter round.
const s = new Uint8Array([101,120,112,97,110,100,32,49,54,45,98,121,116,101,32,107]);
function r(a,b,c,d) {
    let x=a+d; b^=x<<7|x>>>25;
    x=b+a; c^=x<<9|x>>>23;
    x=c+b; d^=x<<13|x>>>19;
    x=d+c; a^=x<<18|x>>>14;
    return a^b^c^d;
}
const iv = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a];
const sigma = [14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3];
const setting = "$scrypt$";
globalThis.cipherExample = [c,s,q,r,iv,sigma,setting];
