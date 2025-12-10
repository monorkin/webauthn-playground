class Webauthn::CredentialCreationOptions
  CHALLANGE_LENGTH = 32
  ES256 = { type: "public-key", alg: -7 }.freeze
  RS256 = { type: "public-key", alg: -257 }.freeze

  attr_reader :relying_party, :id, :name, :display_name

  def initialize(id:, name:, display_name:, relying_party: Webauthn::RelyingParty.new)
    @id = id
    @name = name
    @display_name = display_name
    @relying_party = relying_party
  end

  def challenge
    @challenge ||= Base64.urlsafe_encode64(
      SecureRandom.random_bytes(CHALLANGE_LENGTH),
      padding: false
    )
  end

  def as_json(*)
    {
      challenge: challenge,
      rp: relying_party.as_json,
      user: {
        id: Base64.urlsafe_encode64(id.to_s, padding: false),
        name: name,
        displayName: display_name
      },
      pubKeyCredParams: [
        ES256,
        RS256
      ],
      authenticatorSelection: {
        userVerification: "preferred"
      }
    }
  end
end
