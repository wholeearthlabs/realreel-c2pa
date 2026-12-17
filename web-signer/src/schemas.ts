// Request fields that photos and videos share.

export const ROTATION = { enum: [0, 90, 180, 270] };
export const CHALLENGE = { type: "string", pattern: "^[A-Za-z0-9+/=_-]{16,128}$" };
