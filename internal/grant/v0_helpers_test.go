package grant

import "bytes"

// v0Payload is Biscuit's version 0 signature payload of sb, which §C.8
// refuses: it doesn't bind the previous signature.
func v0Payload(sb signedBlock) []byte {
	var b bytes.Buffer
	b.Write(sb.data)
	b.Write(le32(algEd25519))
	b.Write(sb.nextKey)
	return b.Bytes()
}

// encodeV0 encodes sb as a SignedBlock without a version, which is 0.
func encodeV0(sb signedBlock) []byte {
	var b []byte
	b = pbBytes(b, 1, sb.data)
	b = pbBytes(b, 2, encodePublicKey(sb.nextKey))
	return pbBytes(b, 3, sb.sig)
}
