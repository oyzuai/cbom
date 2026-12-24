# Shows that what was planted is Perl, and that the part of it that needs no other
# modules works.
use strict;
use warnings;
use FindBin;
BEGIN {
    for my $module (qw(Crypt/CBC IO/Socket/SSL)) { $INC{"$module.pm"} = 1 }
}
require "$FindBin::Bin/planted/Planted.pm";
require "$FindBin::Bin/clean/Clean.pm";
print join(' ', Example::Planted->digests('text')), "\n";
print join(' ', Clean::texts('a')), "\n";
