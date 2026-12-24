package Example::Planted;

use strict;
use warnings;

use Digest::MD5 qw(md5_hex);
use Digest::SHA qw(sha256_hex hmac_sha512_hex);
use Crypt::CBC;
use IO::Socket::SSL;

our $VERSION = '1.0.0';

=head1 DESCRIPTION

Uses each algorithm once. This text names others: Digest::MD4, Crypt::RC4->new.

=cut

my $size = 384;

sub digests {
    my ($self, $text) = @_;
    my $sha = Digest::SHA->new($size);
    $sha->add($text);
    # sha1_hex($text)
    return (md5_hex($text), sha256_hex($text), hmac_sha512_hex($text, 'key'), $sha->hexdigest,
        Digest::SHA::sha1_hex($text));
}

sub ciphers {
    my ($self, $key) = @_;
    require Crypt::Mode::CTR;
    require Crypt::AuthEnc::GCM;
    return (
        Crypt::CBC->new(-key => $key, -cipher => 'Blowfish'),
        Crypt::Mode::CTR->new('AES'),
        Crypt::AuthEnc::GCM->new("AES", $key),
    );
}

sub signatures {
    require Crypt::OpenSSL::RSA;
    require Crypt::PK::ECC;
    require Crypt::PK::Ed25519;
    my $rsa = Crypt::OpenSSL::RSA->generate_key(2048);
    $rsa->use_pkcs1_oaep_padding;
    my $curve = Crypt::PK::ECC->new;
    $curve->generate_key('secp384r1');
    return ($rsa, $curve, Crypt::PK::Ed25519->new);
}

sub exchange {
    require Crypt::PK::X25519;
    return Crypt::PK::X25519->new->generate_key;
}

sub passwords {
    my ($self, $password) = @_;
    require Crypt::KeyDerivation;
    return Crypt::KeyDerivation::pbkdf2($password, 'salt', 1000, 'SHA256', 32);
}

sub fetch {
    return IO::Socket::SSL->new(PeerAddr => 'example.com:443', SSL_version => 'TLSv1_2');
}

# What is chosen elsewhere is not known.
sub chosen {
    my ($self, $name) = @_;
    return Digest::SHA->new($name);
}

1;

__END__

=head1 SEE ALSO

Digest::MD4->new
