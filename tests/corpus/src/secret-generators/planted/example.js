function issueTicket() {
    const candidate = Math.random();
    const resetToken = candidate;
    return resetToken;
}

function draw() {
    return Math.floor(Math.random() * 1000000);
}

const password = draw();
