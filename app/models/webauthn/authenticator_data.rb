class Webauthn::AuthenticatorData
  RELYING_PARTY_ID_HASH_LENGTH = 32
  FLAGS_LENGTH = 1
  SIGN_COUNT_LENGTH = 4
  AAGUID_LENGTH = 16
  CREDENTIAL_ID_LENGTH_BYTES = 2

  attr_reader :relying_party_id_hash, :flags, :sign_count, :credential_id, :public_key_bytes

  def self.decode(bytes)
    bytes = bytes.bytes if bytes.is_a?(String)
    position = 0

    relying_party_id_hash = bytes[position, RELYING_PARTY_ID_HASH_LENGTH].pack("C*")
    position += RELYING_PARTY_ID_HASH_LENGTH

    flags = bytes[position]
    position += FLAGS_LENGTH

    sign_count = bytes[position, SIGN_COUNT_LENGTH].pack("C*").unpack1("N")
    position += SIGN_COUNT_LENGTH

    credential_id = nil
    public_key_bytes = nil

    # Check if attested credential data is present (bit 6 of flags)
    if flags & 0x40 != 0
      # Skip AAGUID (16 bytes)
      position += AAGUID_LENGTH

      # Read credential ID length (2 bytes, big-endian)
      credential_id_length = bytes[position, CREDENTIAL_ID_LENGTH_BYTES].pack("C*").unpack1("n")
      position += CREDENTIAL_ID_LENGTH_BYTES

      # Read credential ID
      credential_id = Base64.urlsafe_encode64(bytes[position, credential_id_length].pack("C*"), padding: false)
      position += credential_id_length

      # Rest is the public key in COSE format
      public_key_bytes = bytes[position..].pack("C*")
    end

    new(
      relying_party_id_hash: relying_party_id_hash,
      flags: flags,
      sign_count: sign_count,
      credential_id: credential_id,
      public_key_bytes: public_key_bytes
    )
  end

  def initialize(relying_party_id_hash:, flags:, sign_count:, credential_id:, public_key_bytes:)
    @relying_party_id_hash = relying_party_id_hash
    @flags = flags
    @sign_count = sign_count
    @credential_id = credential_id
    @public_key_bytes = public_key_bytes
  end

  def user_present?
    flags & 0x01 != 0
  end

  def user_verified?
    flags & 0x04 != 0
  end
end
