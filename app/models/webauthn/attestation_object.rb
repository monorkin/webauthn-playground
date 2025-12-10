class Webauthn::AttestationObject
  attr_reader :authenticator_data, :format, :attestation_statement

  delegate :credential_id, :public_key, :public_key_bytes, :sign_count, to: :authenticator_data

  def self.decode(bytes)
    cbor = Webauthn::Cbor.decode(bytes)

    new(
      authenticator_data: Webauthn::AuthenticatorData.decode(cbor["authData"]),
      format: cbor["fmt"],
      attestation_statement: cbor["attStmt"]
    )
  end

  def initialize(authenticator_data:, format:, attestation_statement:)
    @authenticator_data = authenticator_data
    @format = format
    @attestation_statement = attestation_statement
  end
end
