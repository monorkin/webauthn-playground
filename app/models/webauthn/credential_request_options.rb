class Webauthn::CredentialRequestOptions
  CHALLENGE_LENGTH = 32

  attr_reader :relying_party, :credentials

  def initialize(credentials:, relying_party: Webauthn::RelyingParty.new)
    @credentials = credentials
    @relying_party = relying_party
  end

  def challenge
    @challenge ||= Base64.urlsafe_encode64(
      SecureRandom.random_bytes(CHALLENGE_LENGTH),
      padding: false
    )
  end

  def as_json(*)
    {
      challenge: challenge,
      rpId: relying_party.id,
      allowCredentials: credentials.map do |credential|
        {
          type: "public-key",
          id: credential.credential_id
        }
      end,
      userVerification: "preferred"
    }
  end
end
