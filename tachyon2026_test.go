package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testAESEncrypt(t *testing.T, key, iv, plain []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out
}

// testCSPPublicKeyBlob builds a Windows PUBLICKEYBLOB from an RSA public key.
func testCSPPublicKeyBlob(pub *rsa.PublicKey) []byte {
	bits := pub.N.BitLen()
	mod := pub.N.FillBytes(make([]byte, bits/8))
	blob := make([]byte, 20+len(mod))
	blob[0], blob[1] = 6, 2
	binary.LittleEndian.PutUint32(blob[4:], 0xa400)
	binary.LittleEndian.PutUint32(blob[8:], 0x31415352)
	binary.LittleEndian.PutUint32(blob[12:], uint32(bits))
	binary.LittleEndian.PutUint32(blob[16:], uint32(pub.E))
	for i := range mod {
		blob[20+i] = mod[len(mod)-1-i]
	}
	return blob
}

func test2026HandshakeJSON(t *testing.T, serverKey *rsa.PrivateKey, account, token string) (string, *rsa.PrivateKey, [32]byte) {
	t.Helper()
	clientKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var ckaArr [32]byte
	_, _ = rand.Read(ckaArr[:])
	cka := ckaArr[:]
	iv := make([]byte, 16)
	_, _ = rand.Read(iv)
	cpkBlob := testCSPPublicKeyBlob(&clientKey.PublicKey)
	atPlain, _ := json.Marshal(map[string]string{"accountId": account, "accessToken": token})
	at := testAESEncrypt(t, cka, iv, atPlain)
	cpk := testAESEncrypt(t, cka, at[len(at)-16:], cpkBlob)
	rsaEnc := func(plain []byte) string {
		ct, err := rsa.EncryptPKCS1v15(rand.Reader, &serverKey.PublicKey, plain)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(ct)
	}
	obj := map[string]string{
		"AI":  account,
		"AT":  base64.StdEncoding.EncodeToString(at),
		"VB":  rsaEnc(voice2026VB),
		"CKA": rsaEnc(cka),
		"CIA": rsaEnc(iv),
		"CPK": base64.StdEncoding.EncodeToString(cpk),
	}
	raw, _ := json.Marshal(obj)
	return string(raw), clientKey, ckaArr
}

func TestVoiceKeysCreationAndReload(t *testing.T) {
	oldData, oldKeys := DataDir, voiceKeys
	DataDir = t.TempDir()
	defer func() { DataDir, voiceKeys = oldData, oldKeys }()

	key, err := loadOrCreateVoiceKeys()
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	path := filepath.Join(DataDir, "voicekeys.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("key file not created: %v", err)
	}
	var f voiceKeysFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("bad key json: %v", err)
	}
	if f.PublicKey == "" || f.PrivateKey == "" || f.Modulus == "" || f.Exponent != 65537 {
		t.Fatalf("key file missing fields: %+v", f)
	}
	again, err := loadOrCreateVoiceKeys()
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !key.Equal(again) {
		t.Fatal("reload produced a different key")
	}
	// ParsePKCS8 accepts PKCS1 too, just check PEM decodes as RSA.
	if _, err := x509.ParsePKCS1PrivateKey(mustPEM(t, f.PrivateKey)); err != nil {
		t.Fatalf("private key not PKCS1: %v", err)
	}
}

func mustPEM(t *testing.T, s string) []byte {
	t.Helper()
	blocks := strings.Split(s, "\n")
	var out []byte
	in := false
	for _, line := range blocks {
		if strings.HasPrefix(line, "-----BEGIN") {
			in = true
			continue
		}
		if strings.HasPrefix(line, "-----END") {
			break
		}
		if in {
			out = append(out, []byte(line)...)
		}
	}
	dec, err := base64.StdEncoding.DecodeString(string(out))
	if err != nil {
		t.Fatal(err)
	}
	return dec
}

func TestDecryptVoice2026(t *testing.T) {
	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jsonText, clientKey, cka := test2026HandshakeJSON(t, serverKey, "42", "token-123")
	auth, err := decryptVoice2026(serverKey, jsonText)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if auth.account != "42" || auth.token != "token-123" {
		t.Fatalf("account=%q token=%q", auth.account, auth.token)
	}
	// KT decrypts to B, and key == CKA XOR B.
	b, err := rsa.DecryptPKCS1v15(rand.Reader, clientKey, auth.encryptedKey)
	if err != nil || len(b) != 32 {
		t.Fatalf("KT decrypt: %v len=%d", err, len(b))
	}
	for i := range b {
		if auth.key[i] != cka[i]^b[i] {
			t.Fatal("transport key is not CKA XOR B")
		}
	}
	if _, err := decryptVoice2026(serverKey, `{"AI":"42"}`); err == nil {
		t.Fatal("incomplete handshake accepted")
	}
}

func TestVoice2026Helpers(t *testing.T) {
	hs, _ := hexDecode("8BC704010000BB80000003C0000261")
	name, codec, ok := voice2026Handshake(hs)
	if !ok || name != "a" || len(codec) != 9 {
		t.Fatalf("handshake name=%q codec=%x ok=%v", name, codec, ok)
	}
	st := voice2026State{name: "a", id: 7, codec: codec, rooms: []string{"room"}}
	encoded := voice2026WriteState(123, st)
	got, ok := voice2026ReadState(encoded)
	if !ok || len(got.rooms) != 1 || got.rooms[0] != "room" || got.id != 7 {
		t.Fatalf("state roundtrip: %+v ok=%v", got, ok)
	}
	inner := voice2026Header(dissVoiceData, 123)
	inner = binary.BigEndian.AppendUint16(inner, 7)
	inner = append(inner, 0)
	relay := voice2026Header(dissServerRelayUnrel, 123)
	relay = append(relay, 1)
	relay = binary.BigEndian.AppendUint16(relay, 8)
	relay = binary.BigEndian.AppendUint16(relay, uint16(len(inner)))
	relay = append(relay, inner...)
	r, ok := voice2026ReadRelay(relay, 123, 7)
	if !ok || !bytes.Equal(r.inner, inner) {
		t.Fatalf("relay unwrap ok=%v", ok)
	}
	if _, ok := voice2026ReadRelay(relay, 123, 8); ok {
		t.Fatal("forged sender accepted")
	}
}

func TestTachyon2026ApprovalAndEncryptedTransport(t *testing.T) {
	oldKeys := voiceKeys
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	voiceKeys = key
	defer func() { voiceKeys = oldKeys }()

	srv := startVoiceTestServer(t)
	srv.tachyonMu.Lock()
	srv.tachyon.lookupRoom = func(a string) int { return 77 }
	srv.tachyonMu.Unlock()

	c := &testClient{t: t, conn: voiceDial(t, srv.addr)}
	syn, _ := hexDecode("050d0000000ade21a75d5edf080000000010020013bf7f0000010000000000000000010011")
	c.conn.Write(syn)
	token := EncodeJWT(Obj{"sub": "42", "exp": time.Now().Unix() + 3600})
	jsonText, clientKey, _ := test2026HandshakeJSON(t, key, "42", token)

	var w bitWriter
	w.writeInt32BP(int32(len(testHashes)))
	for _, h := range testHashes {
		w.buf = binary.LittleEndian.AppendUint32(w.buf, h)
		w.writeInt32BP(0)
	}
	w.buf = append(w.buf, make([]byte, 8)...) // config hash
	w.buf = binary.LittleEndian.AppendUint32(w.buf, uint32(len(jsonText)))
	w.buf = append(w.buf, jsonText...)
	c.reliable(buildBatch([]mlapiMessage{{typeIdx: 1, payload: w.buf}}))

	approved := c.next(2 * time.Second)
	if approved == nil {
		t.Fatal("not approved")
	}
	// Approval is a packed DR/KT JSON string.
	r := newBitReader(approved[versionHeaderLen(approved):])
	_ = r.readUint64BP()
	_ = r.readInt32BP()
	n := int(r.readUint32BP())
	var sb strings.Builder
	for i := 0; i < n; i++ {
		if r.pos >= len(r.buf) {
			t.Fatal("truncated packed approval")
		}
		count := int(r.buf[r.pos] & 0x03)
		if count == 0 || count > 2 || r.pos+count > len(r.buf) {
			t.Fatal("bad packed character")
		}
		var v uint32
		for j := 0; j < count; j++ {
			v |= uint32(r.buf[r.pos+j]) << (8 * j)
		}
		r.pos += count
		sb.WriteRune(rune(v >> 2))
	}
	if !strings.Contains(sb.String(), `"KT":"`) || !strings.Contains(sb.String(), `"DR":"Carrot"`) {
		t.Fatalf("approval json %q", sb.String())
	}
	// KT is RSA-encrypted to the client key.
	ktStart := strings.Index(sb.String(), `"KT":"`) + len(`"KT":"`)
	ktB64 := sb.String()[ktStart:]
	ktB64 = ktB64[:strings.IndexByte(ktB64, '"')]
	kt, err := base64.StdEncoding.DecodeString(ktB64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rsa.DecryptPKCS1v15(rand.Reader, clientKey, kt); err != nil {
		t.Fatalf("client cannot decrypt KT: %v", err)
	}

	// 2026 Dissonance handshake gets a 2026 handshake response.
	c.sendDiss([]byte{0x8b, 0xc7, dissHandshakeRequest, 1, 0, 0, 3, 0xc0, 0, 0, 0xbb, 0x80, 0, 2, 'a'})
	resp := c.diss()
	if len(resp) != 15 || resp[2] != dissHandshakeResponse {
		t.Fatalf("handshake response %x", resp)
	}
	c.session = binary.BigEndian.Uint32(resp[3:])

	// Encrypted inbound Ping switches the session to Rabbit and the Pong comes
	// back encrypted with the same transport key.
	srv.tachyonMu.Lock()
	peer := srv.tachyon.peers[c.conn.LocalAddr().String()]
	var peerKey []byte
	if peer != nil {
		peerKey = append([]byte(nil), peer.key...)
	}
	srv.tachyonMu.Unlock()
	if peer == nil || len(peerKey) != 32 {
		t.Fatalf("peer key missing: peer=%v keylen=%d", peer != nil, len(peerKey))
	}
	ping := []byte{tachyonPropPing, 0x34, 0x12}
	iv := make([]byte, 8)
	_, _ = rand.Read(iv)
	rabbitTransform(ping, peerKey, iv)
	enc := append(append([]byte(nil), ping...), iv...)
	enc = append(enc, tachyonEncryptedTrailer)
	if _, err := c.conn.Write(enc); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	c.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		n, err := c.conn.Read(buf)
		if err != nil {
			t.Fatalf("no encrypted pong: %v", err)
		}
		pkt := buf[:n]
		if len(pkt) < 10 || pkt[len(pkt)-1] != tachyonEncryptedTrailer {
			continue
		}
		body := append([]byte(nil), pkt[:len(pkt)-9]...)
		rabbitTransform(body, peerKey, pkt[len(pkt)-9:len(pkt)-1])
		if body[0]&0x1f == tachyonPropPong && body[1] == 0x34 && body[2] == 0x12 {
			return
		}
	}
}
