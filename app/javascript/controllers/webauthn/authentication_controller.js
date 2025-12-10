import { Controller } from "@hotwired/stimulus"

export default class extends Controller {
  static values = { options: Object }
  static targets = ["credentialId", "authenticatorData", "clientDataJson", "signature"]

  async authenticate() {
    const options = this.optionsValue

    const publicKeyOptions = {
      ...options,
      challenge: this.base64urlToBuffer(options.challenge),
      allowCredentials: options.allowCredentials.map(cred => ({
        ...cred,
        id: this.base64urlToBuffer(cred.id)
      }))
    }

    try {
      const assertion = await navigator.credentials.get({ publicKey: publicKeyOptions })

      this.credentialIdTarget.value = this.bufferToBase64url(assertion.rawId)
      this.authenticatorDataTarget.value = this.bufferToBase64url(assertion.response.authenticatorData)
      this.clientDataJsonTarget.value = this.bufferToBase64url(assertion.response.clientDataJSON)
      this.signatureTarget.value = this.bufferToBase64url(assertion.response.signature)

      this.element.requestSubmit()
    } catch (error) {
      console.error("WebAuthn authentication failed:", error)
    }
  }

  base64urlToBuffer(base64url) {
    const padding = "=".repeat((4 - (base64url.length % 4)) % 4)
    const base64 = base64url.replace(/-/g, "+").replace(/_/g, "/") + padding
    const binary = atob(base64)
    const buffer = new ArrayBuffer(binary.length)
    const bytes = new Uint8Array(buffer)
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i)
    }
    return buffer
  }

  bufferToBase64url(buffer) {
    const bytes = new Uint8Array(buffer)
    let binary = ""
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i])
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "")
  }
}
