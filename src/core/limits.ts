// Size limits so that hostile input cannot hang or exhaust the page.

/** Longest SD-JWT accepted, after trimming surrounding whitespace (a QR code holds under 3 KB). */
export const MAX_TOKEN_CHARS = 64 * 1024;
/** Raw input is refused before trimming when it is longer than this. */
export const MAX_RAW_INPUT_CHARS = 256 * 1024;
export const MAX_DISCLOSURES = 512;
export const MAX_JSON_DEPTH = 32;
export const MAX_X5C_CERTS = 8;
export const MAX_CHAIN_LENGTH = 8;
export const MAX_KEY_INPUT_BYTES = 256 * 1024;
export const MAX_KEYS_PER_INPUT = 64;
export const MAX_PHOTO_BYTES = 2 * 1024 * 1024;
export const MAX_IMAGE_SIDE = 4096;
export const MAX_IMAGE_PIXELS = 4096 * 4096;
export const MAX_DER_NODES = 20000;
export const MAX_DER_DEPTH = 32;
/** Clock skew allowed for exp, nbf, iat and certificate validity, in seconds. */
export const CLOCK_SKEW_SECONDS = 60;
