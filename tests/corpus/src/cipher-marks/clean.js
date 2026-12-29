// A small integer mixer has shifts and a table of its own.
const table = [14,10,4,8,9,15,13,6,1,12,0,2,11,7,3,5];
function mix(x) {
    x = x<<16|x>>>16;
    x = x<<12|x>>>20;
    x = x<<8|x>>>24;
    return x<<7|x>>>25;
}
globalThis.mixer = [table,mix];
