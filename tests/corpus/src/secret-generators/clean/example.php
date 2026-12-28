<?php
function draw() {
    $key = \rand(0, 10);
    $table = [$key => 'item'];
    $sort_key = \mt_rand(0, 10);
    $colour_code = \mt_rand(0, 255);
    $reset_token = \random_int(0, 100000);
    return $table;
}
