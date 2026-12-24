package Clean;

use strict;
use warnings;

=pod

    Digest::MD5::md5_hex('a')

=cut

# Digest::SHA::sha1_hex('a')
my $help = q{Call Digest::MD5->new or Crypt::RC4->new($key)};

# A function of its own.
sub md5_hex {
    my $text = shift;
    return scalar reverse $text;
}

sub texts {
    my ($name) = @_;
    my $text = <<"TEXT" . <<'PLAIN';
Digest::SHA->new(256) of $name
TEXT
Digest::MD5->new
PLAIN
    $text =~ s/Digest::MD5->new/x/g;
    my $half = length($text) / 2;
    return ($help, $text, md5_hex($name), $half, $name =~ m{Digest::MD5});
}

1;
__DATA__
Digest::MD5->new
