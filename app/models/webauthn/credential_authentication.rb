class Webauthn::CredentialAuthentication
  include ActiveModel::Model
  include ActiveModel::Validations

  attr_accessor :credential, :authenticator_data, :client_data_json, :signature,
                :expected_challenge, :expected_origin

  validate :credential_must_exist
  validate :type_must_be_webauthn_get
  validate :challenge_must_match
  validate :origin_must_match
  validate :signature_must_be_valid

  private
    def client_data
      @client_data ||= JSON.parse(Base64.urlsafe_decode64(client_data_json))
    end

    def authenticator_data_bytes
      @authenticator_data_bytes ||= Base64.urlsafe_decode64(authenticator_data)
    end

    def signature_bytes
      @signature_bytes ||= Base64.urlsafe_decode64(signature)
    end

    def client_data_json_bytes
      @client_data_json_bytes ||= Base64.urlsafe_decode64(client_data_json)
    end

    def credential_must_exist
      unless credential.present?
        errors.add(:base, "Credential not found")
      end
    end

    def type_must_be_webauthn_get
      unless client_data["type"] == "webauthn.get"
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

    def signature_must_be_valid
      return unless credential.present?

      public_key = Webauthn::CoseKey.decode(credential.public_key).to_openssl_key
      client_data_hash = Digest::SHA256.digest(client_data_json_bytes)
      signed_data = authenticator_data_bytes + client_data_hash

      unless public_key.verify("SHA256", signature_bytes, signed_data)
        errors.add(:base, "Invalid signature")
      end
    end
end
