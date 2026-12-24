require_relative 'lib/planted'
run ->(env) { [200, {}, [Digest::SHA2.new(384).hexdigest(env['PATH_INFO'])]] }
