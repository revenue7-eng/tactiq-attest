// tqverify: an independent check of one tactiq-attest envelope (v2, TPM quote).
//
// Written in Go from the published description only: tactiq-attest README.md,
// docs/ddr/DDR-004-quote-envelope-v2.md, docs/envelope-sample/README.md, the
// TPM 2.0 Library specification (TPMS_ATTEST, TPM2B_PUBLIC) and the Linux IMA
// binary measurement list format. The code of tools/envelope-verify,
// crates/attest-* and tools/independent was not read.
//
// Usage:
//
//	tqverify -stem S -ak ak.pub -device ID -ref pcr-ref.json -slot A
//	         [-nonce HEX] [-highest N] [-ima LIST [-log-pcrs 10,11,12]]
//
// Exit 0 and "VERDICT ACCEPT", or exit 1 and "VERDICT REJECT <reason>".
// Every reason found is printed; the verdict names the first in check order.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strconv"
	"strings"
)

type msg struct {
	device  []byte
	counter uint64
	sel     []byte // 5 bytes: hashAlg(2) || pcrSelect(3)
	pcrHash []byte
	evHash  []byte
}

type quote struct {
	magic     uint32
	typ       uint16
	extra     []byte
	hashAlg   uint16
	selBytes  []byte
	banks     uint32
	pcrDigest []byte
}

type reject struct{ reason, detail string }

var rejects []reject

func fail(reason, detail string) {
	rejects = append(rejects, reject{reason, detail})
}

func readFile(p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot read", p, ":", err)
		os.Exit(2)
	}
	return b
}

// --- parsers ---------------------------------------------------------------

func parseMsg(b []byte) (*msg, error) {
	if len(b) != 93 {
		return nil, fmt.Errorf(".msg is %d bytes, the format fixes 93", len(b))
	}
	return &msg{b[0:16], binary.BigEndian.Uint64(b[16:24]), b[24:29], b[29:61], b[61:93]}, nil
}

type rd struct {
	b   []byte
	off int
	err error
}

func (r *rd) n(k int) []byte {
	if r.err != nil {
		return nil
	}
	if k < 0 || r.off+k > len(r.b) {
		r.err = errors.New("truncated")
		return nil
	}
	s := r.b[r.off : r.off+k]
	r.off += k
	return s
}
func (r *rd) u8() uint8 {
	s := r.n(1)
	if s == nil {
		return 0
	}
	return s[0]
}
func (r *rd) u16() uint16 {
	s := r.n(2)
	if s == nil {
		return 0
	}
	return binary.BigEndian.Uint16(s)
}
func (r *rd) u32() uint32 {
	s := r.n(4)
	if s == nil {
		return 0
	}
	return binary.BigEndian.Uint32(s)
}
func (r *rd) tpm2b() []byte { return r.n(int(r.u16())) }

// TPMS_ATTEST with TPMS_QUOTE_INFO (TPM 2.0 Part 2, 10.12.8 and 10.12.1).
func parseAttest(b []byte) (*quote, error) {
	r := &rd{b: b}
	q := &quote{}
	q.magic = r.u32()
	q.typ = r.u16()
	r.tpm2b() // qualifiedSigner, not compared (DDR-004 decision 3)
	q.extra = r.tpm2b()
	r.n(17) // clockInfo: clock u64, resetCount u32, restartCount u32, safe u8
	r.n(8)  // firmwareVersion
	q.banks = r.u32()
	if q.banks != 1 {
		if r.err == nil {
			return q, fmt.Errorf("quote selects %d banks, one is required", q.banks)
		}
	} else {
		q.hashAlg = r.u16()
		q.selBytes = r.n(int(r.u8()))
	}
	q.pcrDigest = r.tpm2b()
	if r.err != nil {
		return nil, fmt.Errorf("TPMS_ATTEST: %v", r.err)
	}
	if r.off != len(b) {
		return nil, fmt.Errorf("TPMS_ATTEST: %d trailing bytes", len(b)-r.off)
	}
	return q, nil
}

// TPM2B_PUBLIC of an ECC key; enforces the AK rule of DDR-004 decision 4.
func parseAK(b []byte) (*ecdsa.PublicKey, error) {
	r := &rd{b: b}
	body := r.tpm2b()
	if r.err != nil || r.off != len(b) {
		return nil, errors.New("TPM2B_PUBLIC: bad size")
	}
	r = &rd{b: body}
	typ := r.u16()
	r.u16() // nameAlg
	attrs := r.u32()
	r.tpm2b() // authPolicy
	sym := r.u16()
	if sym != 0x0010 {
		return nil, fmt.Errorf("symmetric scheme 0x%04x, an AK has none", sym)
	}
	scheme := r.u16()
	var schemeHash uint16
	if scheme != 0x0010 {
		schemeHash = r.u16()
	}
	curve := r.u16()
	kdf := r.u16()
	if kdf != 0x0010 {
		return nil, fmt.Errorf("KDF scheme 0x%04x, an AK has none", kdf)
	}
	x := r.tpm2b()
	y := r.tpm2b()
	if r.err != nil || r.off != len(body) {
		return nil, errors.New("TPMT_PUBLIC: malformed")
	}
	const (
		fixedTPM            = 1 << 1
		fixedParent         = 1 << 4
		sensitiveDataOrigin = 1 << 5
		restricted          = 1 << 16
		decrypt             = 1 << 17
		sign                = 1 << 18
	)
	need := uint32(fixedTPM | fixedParent | sensitiveDataOrigin | restricted | sign)
	if typ != 0x0023 {
		return nil, fmt.Errorf("key type 0x%04x, not ECC", typ)
	}
	if attrs&need != need || attrs&decrypt != 0 {
		return nil, fmt.Errorf("objectAttributes 0x%08x do not make an AK", attrs)
	}
	if scheme != 0x0018 || schemeHash != 0x000b || curve != 0x0003 {
		return nil, fmt.Errorf("scheme 0x%04x/0x%04x curve 0x%04x, want ECDSA-SHA256 on P-256", scheme, schemeHash, curve)
	}
	pk := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	if !pk.Curve.IsOnCurve(pk.X, pk.Y) {
		return nil, errors.New("AK point is not on P-256")
	}
	return pk, nil
}

// Evidence bundle: tag(u16 BE) || len(u32 BE) || body, repeated.
type section struct {
	tag  uint16
	body []byte
}

func parseBundle(b []byte) ([]section, error) {
	var out []section
	for off := 0; off < len(b); {
		if len(b)-off < 6 {
			return nil, errors.New("bundle: truncated section header")
		}
		tag := binary.BigEndian.Uint16(b[off:])
		l := binary.BigEndian.Uint32(b[off+2:])
		off += 6
		if tag == 0x0000 || tag == 0xFFFF {
			return nil, fmt.Errorf("bundle: forbidden tag 0x%04x", tag)
		}
		if uint64(l) > uint64(len(b)-off) {
			return nil, errors.New("bundle: section length past the end")
		}
		out = append(out, section{tag, b[off : off+int(l)]})
		off += int(l)
	}
	return out, nil
}

// --- reference and IMA -------------------------------------------------------

func refPCRs(path, slot string) (map[int][]byte, error) {
	var ref struct {
		Format string                     `json:"format"`
		Bank   string                     `json:"bank"`
		PCR    map[string]json.RawMessage `json:"pcr"`
	}
	if err := json.Unmarshal(readFile(path), &ref); err != nil {
		return nil, err
	}
	if ref.Bank != "sha256" {
		return nil, fmt.Errorf("reference bank %q, sha256 expected", ref.Bank)
	}
	out := map[int][]byte{}
	for k, raw := range ref.PCR {
		i, err := strconv.Atoi(k)
		if err != nil {
			return nil, err
		}
		var s string
		if json.Unmarshal(raw, &s) != nil {
			var bySlot map[string]string
			if err := json.Unmarshal(raw, &bySlot); err != nil {
				return nil, err
			}
			var ok bool
			if s, ok = bySlot[slot]; !ok {
				return nil, fmt.Errorf("reference has no PCR %d for slot %s", i, slot)
			}
		}
		v, err := hex.DecodeString(s)
		if err != nil || len(v) != 32 {
			return nil, fmt.Errorf("reference PCR %d is not 32 bytes of hex", i)
		}
		out[i] = v
	}
	return out, nil
}

type imaEntry struct {
	pcr    uint32
	extend []byte // sha256-bank extend value
}

// Linux IMA binary_runtime_measurements, SHA-1 template digest form:
// pcr(u32 LE) || digest(20) || nameLen(u32 LE) || name || dataLen(u32 LE) || data.
// The SHA-256 bank is extended with SHA-256 over the template data; a
// violation (all-zero SHA-1 digest) extends all ones.
func parseIMA(b []byte) ([]imaEntry, error) {
	var out []imaEntry
	le := binary.LittleEndian
	for off := 0; off < len(b); {
		if len(b)-off < 28 {
			return nil, fmt.Errorf("IMA list: truncated at byte %d", off)
		}
		pcr := le.Uint32(b[off:])
		d := b[off+4 : off+24]
		nl := int(le.Uint32(b[off+24:]))
		off += 28
		if nl <= 0 || nl > 255 || off+nl+4 > len(b) {
			return nil, fmt.Errorf("IMA list: bad template name at entry %d", len(out))
		}
		off += nl
		dl := int(le.Uint32(b[off:]))
		off += 4
		if dl < 0 || off+dl > len(b) {
			return nil, fmt.Errorf("IMA list: bad template data at entry %d", len(out))
		}
		data := b[off : off+dl]
		off += dl
		var ext []byte
		if bytes.Equal(d, make([]byte, 20)) {
			ext = bytes.Repeat([]byte{0xff}, 32)
		} else {
			if h := sha1.Sum(data); !bytes.Equal(h[:], d) {
				return nil, fmt.Errorf("IMA list: entry %d template digest does not match its data", len(out))
			}
			h := sha256.Sum256(data)
			ext = h[:]
		}
		out = append(out, imaEntry{pcr, ext})
	}
	return out, nil
}

func extend(pcr, v []byte) []byte {
	h := sha256.Sum256(append(append([]byte{}, pcr...), v...))
	return h[:]
}

func selected(sel []byte) []int {
	var idx []int
	for i, b := range sel {
		for bit := 0; bit < 8; bit++ {
			if b&(1<<bit) != 0 {
				idx = append(idx, i*8+bit)
			}
		}
	}
	return idx
}

// missing: the keys of want that idx does not have, sorted.
func missing[T any](idx []int, want map[int]T) []int {
	have := map[int]bool{}
	for _, i := range idx {
		have[i] = true
	}
	var out []int
	for i := range want {
		if !have[i] {
			out = append(out, i)
		}
	}
	sort.Ints(out)
	return out
}

func composite(idx []int, val map[int][]byte) []byte {
	h := sha256.New()
	for _, i := range idx {
		h.Write(val[i])
	}
	return h.Sum(nil)
}

// --- main --------------------------------------------------------------------

func main() {
	stem := flag.String("stem", "", "envelope stem")
	akPath := flag.String("ak", "", "AK TPM2B_PUBLIC")
	device := flag.String("device", "", "expected device id")
	refPath := flag.String("ref", "", "PCR reference (tactiq-pcr-reference/2)")
	slot := flag.String("slot", "", "slot of the reference")
	nonceHex := flag.String("nonce", "", "verifier nonce, hex")
	highest := flag.String("highest", "", "highest counter already accepted")
	imaPath := flag.String("ima", "", "IMA binary measurement list")
	logPCRs := flag.String("log-pcrs", "", "with -ima: PCRs the accepted build's IMA policy extends")
	flag.Parse()
	named := map[int]bool{}
	if *logPCRs != "" {
		for _, x := range strings.Split(*logPCRs, ",") {
			i, err := strconv.Atoi(x)
			if err != nil || i < 0 || i > 23 || *imaPath == "" {
				fmt.Fprintln(os.Stderr, "bad -log-pcrs, or no -ima given with it")
				os.Exit(2)
			}
			named[i] = true
		}
	}
	if *stem == "" || *akPath == "" || *device == "" || *refPath == "" || *slot == "" {
		flag.Usage()
		os.Exit(2)
	}

	// 1. message
	m, err := parseMsg(readFile(*stem + ".msg"))
	if err != nil {
		finish("Malformed", err.Error())
	}
	fmt.Printf("device      %q\ncounter     %d\n", strings.TrimRight(string(m.device), "\x00"), m.counter)

	// 2. trust entry for the device
	dev := make([]byte, 16)
	copy(dev, *device)
	if len(*device) > 16 || !bytes.Equal(dev, m.device) {
		finish("UnknownDevice", "message names another device")
	}
	ak, err := parseAK(readFile(*akPath))
	if err != nil {
		// 3. form must match: the entry must be an AK for a quote envelope
		finish("QuoteBindingFail", "trust entry is not an AK: "+err.Error())
	}

	// 4. quote structure
	attestRaw := readFile(*stem + ".attest")
	q, err := parseAttest(attestRaw)
	if err != nil {
		finish("Malformed", err.Error())
	}
	if q.magic != 0xff544347 || q.typ != 0x8018 {
		finish("Malformed", fmt.Sprintf("magic 0x%08x type 0x%04x, not a TPM quote", q.magic, q.typ))
	}

	// 5. signature over .attest
	sig := readFile(*stem + ".sig")
	dig := sha256.Sum256(attestRaw)
	if !ecdsa.VerifyASN1(ak, dig[:], sig) {
		finish("SignatureFail", "AK signature over .attest does not verify")
	}
	fmt.Println("signature   ok (AK over .attest)")

	// 6. quote commits to the message
	mh := sha256.Sum256(readFile(*stem + ".msg"))
	if !bytes.Equal(q.extra, mh[:]) {
		fail("QuoteBindingFail", "extraData is not SHA-256 of .msg")
	}
	// 7. selection and digest
	if q.banks != 1 || binary.BigEndian.Uint16(m.sel[0:2]) != q.hashAlg || !bytes.Equal(m.sel[2:], q.selBytes) {
		fail("QuoteBindingFail", "quote PCR selection differs from the message's")
	}
	if !bytes.Equal(q.pcrDigest, m.pcrHash) {
		fail("QuoteBindingFail", "pcrDigest differs from pcr_hash in .msg")
	}
	if len(rejects) > 0 {
		finish("", "")
	}
	fmt.Println("binding     ok (quote -> message)")

	// 8. evidence bundle (missing file means empty)
	bundle, err := os.ReadFile(*stem + ".bundle")
	if err != nil {
		bundle = nil
	}
	bh := sha256.Sum256(bundle)
	if !bytes.Equal(bh[:], m.evHash) {
		finish("EvidenceBindingFail", "SHA-256 of the bundle differs from evidence_hash")
	}
	secs, err := parseBundle(bundle)
	if err != nil {
		finish("Malformed", err.Error())
	}
	fmt.Printf("bundle      ok (%d bytes, %d sections)\n", len(bundle), len(secs))

	// freshness
	var nonces [][]byte
	for _, s := range secs {
		if s.tag == 0x0005 {
			nonces = append(nonces, s.body)
		}
	}
	switch {
	case *nonceHex != "":
		want, err := hex.DecodeString(*nonceHex)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad -nonce")
			os.Exit(2)
		}
		if len(nonces) != 1 || !bytes.Equal(nonces[0], want) {
			fail("NonceMismatch", fmt.Sprintf("bundle carries %d nonce section(s), none equal to the one given", len(nonces)))
		} else {
			fmt.Println("freshness   ok (your nonce is in the quoted message)")
		}
	case len(nonces) > 0:
		fail("FreshnessNotChecked", "the envelope carries a verifier nonce; pass -nonce with the one you chose")
	case *highest != "":
		h, err := strconv.ParseUint(*highest, 10, 64)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad -highest")
			os.Exit(2)
		}
		if m.counter <= h {
			fail("Stale", fmt.Sprintf("counter %d is not above %d", m.counter, h))
		} else {
			fmt.Println("freshness   ok (counter above the highest accepted)")
		}
	default:
		fmt.Println("freshness   not established (no nonce, no highest counter)")
	}

	// measured state against the reference
	ref, err := refPCRs(*refPath, *slot)
	if err != nil {
		fmt.Fprintln(os.Stderr, "reference:", err)
		os.Exit(2)
	}
	if q.hashAlg != 0x000b {
		finish("UnrecognizedState", "quote bank is not sha256")
	}
	idx := selected(q.selBytes)
	var beyond []int
	for _, i := range idx {
		if _, ok := ref[i]; !ok {
			beyond = append(beyond, i)
		}
	}
	vals := map[int][]byte{}
	for i, v := range ref {
		vals[i] = v
	}
	// What the quote leaves out is not known, whatever the rest of it says.
	if out := missing(idx, ref); len(out) > 0 {
		finish("UnrecognizedState", fmt.Sprintf("the quote leaves out PCR %v, which the reference fixes", out))
	}
	var entries []imaEntry
	if *imaPath != "" {
		if entries, err = parseIMA(readFile(*imaPath)); err != nil {
			finish("Malformed", err.Error())
		}
		must := map[int]bool{10: true} // boot_aggregate, the first entry of every list
		for i := range named {
			must[i] = true
		}
		for _, e := range entries {
			must[int(e.pcr)] = true
		}
		if out := missing(idx, must); len(out) > 0 {
			finish("UnrecognizedState", fmt.Sprintf("the quote leaves out PCR %v, which the IMA policy extends", out))
		}
	}
	if len(beyond) == 0 {
		if !bytes.Equal(composite(idx, vals), q.pcrDigest) {
			fail("UnrecognizedState", "quoted PCRs are not the reference's for slot "+*slot)
		}
	} else if *imaPath == "" {
		fail("UnrecognizedState", fmt.Sprintf("quote covers PCR %v beyond the reference and no IMA list was given", beyond))
	} else {
		run := map[int][]byte{}
		for _, i := range beyond {
			run[i] = make([]byte, 32)
			vals[i] = run[i]
		}
		matched := -1
		if bytes.Equal(composite(idx, vals), q.pcrDigest) {
			matched = 0
		}
		for k, e := range entries {
			if matched >= 0 {
				break
			}
			p := int(e.pcr)
			if _, ok := run[p]; !ok {
				if _, inRef := ref[p]; inRef {
					fail("UnrecognizedState", fmt.Sprintf("IMA entry %d extends PCR %d, which the reference fixes", k, p))
					break
				}
				continue // a PCR the quote does not cover
			}
			run[p] = extend(run[p], e.extend)
			vals[p] = run[p]
			if bytes.Equal(composite(idx, vals), q.pcrDigest) {
				matched = k + 1
			}
		}
		if matched < 0 {
			fail("UnrecognizedState", fmt.Sprintf("no prefix of the %d-entry IMA list, with the reference's PCRs for slot %s, gives the quoted digest", len(entries), *slot))
		} else {
			sort.Ints(beyond)
			fmt.Printf("state       ok (PCR 0-9 = reference slot %s; PCR %v replayed from IMA entries 1..%d of %d)\n", *slot, beyond, matched, len(entries))
		}
	}
	finish("", "")
}

func finish(reason, detail string) {
	if reason != "" {
		fail(reason, detail)
	}
	if len(rejects) == 0 {
		fmt.Println("VERDICT     ACCEPT")
		os.Exit(0)
	}
	for _, r := range rejects {
		fmt.Printf("refused     %s: %s\n", r.reason, r.detail)
	}
	fmt.Printf("VERDICT     REJECT %s\n", rejects[0].reason)
	os.Exit(1)
}
