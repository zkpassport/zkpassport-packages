/** What the ZKPassport app attests, the attestationType of the client data its device signs */
export enum AttestationType {
  /** A face matched against a chip's DG2, whose hash the chip supplied */
  FACE_MATCH = 1,
  /**
   * A face matched against the portrait of an ID read by camera, attesting the digest the device
   * computed over its DG1 and portrait. The tier 2 circuits accept only this, as a forged chip
   * could make its DG2 hash equal any digest.
   */
  ATTESTED_ID = 2,
  /** An address and how it was verified */
  ADDRESS = 3,
}
