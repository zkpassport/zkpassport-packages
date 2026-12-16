const SIGNED_ATTR_INPUT_SIZE = 256
const DG1_INPUT_SIZE = 95
const E_CONTENT_INPUT_SIZE = 700

// Doing it this way as this fixes a weird issue where the constant arrays are not being exported
// if you export them directly when they are declared
export { SIGNED_ATTR_INPUT_SIZE, DG1_INPUT_SIZE, E_CONTENT_INPUT_SIZE }
