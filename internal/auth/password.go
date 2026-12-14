// Package auth hashes passwords with argon2id from golang.org/x/crypto.
//
// Parameters follow the OWASP low-memory recommendation: 19 MiB, two
// iterations, one thread. The encoding keeps those parameters so a later
// change can still verify hashes written by this version.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    = 2
	argonMemory  = 19 * 1024
	argonThreads = 1
	argonKeyLen  = 32
	saltLen      = 16
)

// Hash returns an encoded argon2id hash of password.
func Hash(password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(sum),
	), nil
}

// Verify reports whether password matches an encoded hash from Hash.
func Verify(encoded, password string) bool {
	salt, sum, time, memory, threads, ok := decode(encoded)
	if !ok {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, time, memory, threads, uint32(len(sum)))
	return subtle.ConstantTimeCompare(got, sum) == 1
}

func decode(encoded string) (salt, sum []byte, time, memory uint32, threads uint8, ok bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || !strings.HasPrefix(parts[2], "v=") {
		return nil, nil, 0, 0, 0, false
	}
	var mem, t, p int
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &t, &p); err != nil {
		return nil, nil, 0, 0, 0, false
	}
	if mem < 8*1024 || mem > 256*1024 || t < 1 || t > 10 || p < 1 || p > 4 {
		return nil, nil, 0, 0, 0, false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return nil, nil, 0, 0, 0, false
	}
	sum, err = base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(sum) < 16 {
		return nil, nil, 0, 0, 0, false
	}
	return salt, sum, uint32(t), uint32(mem), uint8(p), true
}

// AcceptPassword reports whether a new password is an acceptable length.
func AcceptPassword(password string) error {
	if len(password) < 12 || len(password) > 128 {
		return errors.New("password must be 12 to 128 characters")
	}
	return nil
}

// DummyHash is verified when the user is missing or locked so those
// requests still pay for argon2id.
var DummyHash = func() string {
	h, err := Hash("spm-dummy-password")
	if err != nil {
		panic(err)
	}
	return h
}()
