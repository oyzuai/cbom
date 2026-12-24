# The same shop, as Chef sets it up.
include_recipe 'nginx'

openssl_dhparam '/etc/shop/dhparam.pem' do
  key_length 4096
end

openssl_rsa_private_key '/etc/shop/tls.key' do
  key_pass 'hunter2'
  key_cipher 'aes-256-cbc'
  key_length 3072
  not_if { ::File.exist?('/etc/shop/tls.key') }
end

template '/etc/nginx/conf.d/shop.conf' do
  source 'shop.conf.erb'
  variables(
    ssl_ciphers: 'DHE-RSA-CAMELLIA256-SHA256',
    password: node['shop']['password']
  )
  notifies :reload, 'service[nginx]', :delayed
end

file '/etc/ssh/sshd_config.d/macs.conf' do
  content <<~CONF
    MACs umac-128-etm@openssh.com
    KexAlgorithms #{node['shop']['ssh']['kex']}
  CONF
end

bash 'sign the list' do
  code <<-SCRIPT
    openssl dgst -sha384 -sign /etc/shop/tls.key list > list.sig
  SCRIPT
  only_if 'openssl version'
end

file '/etc/ssl/old.cnf' do
  content 'default_md = md4'
  action :delete
end
