<!doctype html>
<title>md5("in a page")</title>
<?php if (isset($_GET['name'])): ?>
<p>sha1("also in a page"), <?= hash('ripemd160', $_GET['name']) ?></p>
<?php endif ?>
