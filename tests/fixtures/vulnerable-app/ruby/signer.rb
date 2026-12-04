require 'openssl'
require 'jwt'

key = OpenSSL::PKey::RSA.new(2048)
ec = OpenSSL::PKey::EC.generate('prime256v1')
token = JWT.encode({ sub: 1 }, key, 'RS256')
digest = OpenSSL::Digest::SHA1.hexdigest('x')
