class Webauthn::CredentialRegistration
  include ActiveModel::Model
  include ActiveModel::Validations

  attr_accessor :client_data_json, :attestation_object, :expected_challenge, :expected_origin

  validate :type_must_be_webauthn_create
  validate :challenge_must_match
  validate :origin_must_match

  def credential_id
    attestation.credential_id
  end

  def public_key_bytes
    attestation.public_key_bytes
  end

  def sign_count
    attestation.sign_count
  end

  private
    def client_data
      @client_data ||= JSON.parse(Base64.urlsafe_decode64(client_data_json))
    end

    def attestation
      @attestation ||= Webauthn::AttestationObject.decode(Base64.urlsafe_decode64(attestation_object))
    end

    def type_must_be_webauthn_create
      unless client_data["type"] == "webauthn.create"
        errors.add(:base, "Invalid type: #{client_data["type"]}")
      end
    end

    def challenge_must_match
      unless ActiveSupport::SecurityUtils.secure_compare(expected_challenge.to_s, client_data["challenge"].to_s)
        errors.add(:base, "Challenge mismatch")
      end
    end

    def origin_must_match
      unless client_data["origin"] == expected_origin
        errors.add(:base, "Origin mismatch")
      end
    end
end
