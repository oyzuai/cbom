<?php
// Packs a folder into a phar: php -d phar.readonly=0 phar.php folder file [gz]
[, $folder, $file] = $argv;
$phar = new Phar($file, 0, 'planted.phar');
$phar->buildFromDirectory($folder);
$phar->setStub("#!/usr/bin/env php\n<?php\nPhar::mapPhar('planted.phar');\nrequire 'phar://planted.phar/src/Planted.php';\n__HALT_COMPILER();");
if (($argv[3] ?? '') === 'gz') {
    $phar->compressFiles(Phar::GZ);
}
