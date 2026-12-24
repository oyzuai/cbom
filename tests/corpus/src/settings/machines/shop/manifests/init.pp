# A shop, as Puppet sets it up.
class shop (
  # What it is by default is up to whoever uses it.
  String $cipher_suite = 'RC4-SHA',
  Sensitive[String] $password = Sensitive('hunter2'),
) {
  $ciphers = ['chacha20-poly1305@openssh.com', 'aes256-gcm@openssh.com']

  class { 'nginx':
    ssl_protocols => 'TLSv1.2 TLSv1.3',
    ssl_ciphers   => 'ECDHE-ECDSA-AES256-GCM-SHA384:!3DES',
  }

  sshd_config { 'KexAlgorithms':
    ensure => present,
    value  => 'curve25519-sha256',
  }

  file { '/etc/ssh/sshd_config.d/ciphers.conf':
    ensure  => file,
    mode    => '0600',
    content => @("CONF"/L),
      Ciphers ${join($ciphers, ',')}
      MACs hmac-sha2-512-etm@openssh.com
      | CONF
    require => Package['openssh-server'],
  }

  # This takes something away.
  file { '/etc/ssl/old.cnf':
    ensure  => absent,
    content => 'default_md = md4',
  }

  ssl_pkey { '/etc/shop/tls.key':
    ensure         => present,
    authentication => 'ec',
    curve          => 'secp384r1',
  }

  dhparam { '/etc/shop/dhparam.pem':
    size => 3072,
  }

  exec { 'openssl genrsa -out /etc/shop/token.key 4096':
    path   => ['/usr/bin'],
    unless => 'openssl dgst -sha3-256 /etc/shop/token.key',
  }

  user { 'shop':
    ensure   => present,
    password => pw_hash($password, 'SHA-512', 'planted'),
  }

  mysql_user { 'shop@localhost':
    password_hash => Deferred('mysql::password', [$password]),
  }
}
