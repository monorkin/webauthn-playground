class Webauthn::CoseKey
  # COSE key types
  EC2 = 2
  RSA = 3

  # COSE algorithms
  ES256 = -7
  RS256 = -257

  # COSE EC2 curves
  P256 = 1

  attr_reader :key_type, :algorithm, :parameters

  def self.decode(bytes)
    data = Webauthn::Cbor.decode(bytes)
    new(
      key_type: data[1],
      algorithm: data[3],
      parameters: data
    )
  end

  def initialize(key_type:, algorithm:, parameters:)
    @key_type = key_type
    @algorithm = algorithm
    @parameters = parameters
  end

  def to_openssl_key
    case key_type
    when EC2
      build_ec_key
    when RSA
      build_rsa_key
    else
      raise "Unsupported key type: #{key_type}"
    end
  end

  private
    def build_ec_key
      curve = parameters[-1]
      raise "Unsupported curve: #{curve}" unless curve == P256

      x = parameters[-2]
      y = parameters[-3]

      # Uncompressed point format: 0x04 || x || y
      public_key_bytes = [0x04, *x.bytes, *y.bytes].pack("C*")

      asn1 = OpenSSL::ASN1::Sequence([
        OpenSSL::ASN1::Sequence([
          OpenSSL::ASN1::ObjectId("id-ecPublicKey"),
          OpenSSL::ASN1::ObjectId("prime256v1")
        ]),
        OpenSSL::ASN1::BitString(public_key_bytes)
      ])

      OpenSSL::PKey::EC.new(asn1.to_der)
    end

    def build_rsa_key
      n = OpenSSL::BN.new(parameters[-1], 2)
      e = OpenSSL::BN.new(parameters[-2], 2)

      asn1 = OpenSSL::ASN1::Sequence([
        OpenSSL::ASN1::Sequence([
          OpenSSL::ASN1::ObjectId("rsaEncryption"),
          OpenSSL::ASN1::Null.new(nil)
        ]),
        OpenSSL::ASN1::BitString(
          OpenSSL::ASN1::Sequence([
            OpenSSL::ASN1::Integer(n),
            OpenSSL::ASN1::Integer(e)
          ]).to_der
        )
      ])

      OpenSSL::PKey::RSA.new(asn1.to_der)
    end
end
