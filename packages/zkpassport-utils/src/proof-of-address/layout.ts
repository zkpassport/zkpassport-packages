// Byte sizes that more than one utils module needs. No index re-exports this file.

// A location reading's fields, in order: whether one was taken, latitude and longitude (signed,
// 1e-5 degrees), accuracy in metres and unix time in seconds
export const PRESENT_BYTES = 1
export const COORDINATE_BYTES = 4
export const ACCURACY_BYTES = 4
export const TIMESTAMP_BYTES = 8

export const LATITUDE_OFFSET = PRESENT_BYTES
export const LONGITUDE_OFFSET = LATITUDE_OFFSET + COORDINATE_BYTES
export const ACCURACY_OFFSET = LONGITUDE_OFFSET + COORDINATE_BYTES
export const TIMESTAMP_OFFSET = ACCURACY_OFFSET + ACCURACY_BYTES

/** The size of an encoded location reading */
export const ADDRESS_LOCATION_LENGTH = TIMESTAMP_OFFSET + TIMESTAMP_BYTES

/** The fixed size of an address proof's committed inputs */
export const ADDRESS_COMMITTED_INPUTS_LENGTH = 509
