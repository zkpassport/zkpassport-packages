/** The circuits' DG1 input size; a TD3 DG1 is 93 bytes and gets zero-padded to it */
export const DG1_INPUT_LENGTH = 95

/** Zero-pad a DG1 to the circuits' input size */
export function padDg1(dg1: Uint8Array): Uint8Array {
  if (dg1.length > DG1_INPUT_LENGTH) {
    throw new Error(
      `DG1 is ${dg1.length} bytes, more than the ${DG1_INPUT_LENGTH} the circuits take`,
    )
  }
  const padded = new Uint8Array(DG1_INPUT_LENGTH)
  padded.set(dg1)
  return padded
}
