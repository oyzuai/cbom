<?php
function issue_ticket() {
    $candidate = \mt_rand(100000, 999999);
    $reset_token = $candidate;
    return $reset_token;
}

function generate_otp() {
    return \rand(100000, 999999);
}
