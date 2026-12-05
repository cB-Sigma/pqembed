// Cross-checks pqembed's ML-KEM (mlkem-native) against Go's crypto/mlkem,
// an independent implementation. Set PQEMBED_MLKEM_DRIVER to the built
// test/drivers/mlkem_vectors.c binary.
package mlkem

import (
	"bufio"
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

type driver struct {
	in  *bufio.Writer
	out *bufio.Scanner
}

func start(t *testing.T) *driver {
	path := os.Getenv("PQEMBED_MLKEM_DRIVER")
	if path == "" {
		t.Skip("PQEMBED_MLKEM_DRIVER not set")
	}
	cmd := exec.Command(path)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stdin.Close(); cmd.Wait() })
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	return &driver{bufio.NewWriter(stdin), sc}
}

func (d *driver) call(t *testing.T, args ...any) []string {
	t.Helper()
	parts := make([]string, len(args))
	for i, a := range args {
		if b, ok := a.([]byte); ok {
			parts[i] = hex.EncodeToString(b)
		} else {
			parts[i] = fmt.Sprint(a)
		}
	}
	fmt.Fprintln(d.in, strings.Join(parts, " "))
	d.in.Flush()
	if !d.out.Scan() {
		t.Fatal("driver exited")
	}
	return strings.Fields(d.out.Text())
}

func unhex(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type level struct {
	n      int
	newDK  func([]byte) (dk, error)
	newEK  func([]byte) (ek, error)
	ekSize int
}

type dk interface {
	Decapsulate([]byte) ([]byte, error)
	EncapsulationKey() ek
}
type ek interface {
	Bytes() []byte
	Encapsulate() ([]byte, []byte)
}

type dk768 struct{ *mlkem.DecapsulationKey768 }

func (d dk768) EncapsulationKey() ek { return d.DecapsulationKey768.EncapsulationKey() }

type dk1024 struct{ *mlkem.DecapsulationKey1024 }

func (d dk1024) EncapsulationKey() ek { return d.DecapsulationKey1024.EncapsulationKey() }

var levels = []level{
	{768, func(s []byte) (dk, error) { k, err := mlkem.NewDecapsulationKey768(s); return dk768{k}, err },
		func(b []byte) (ek, error) { return mlkem.NewEncapsulationKey768(b) }, mlkem.EncapsulationKeySize768},
	{1024, func(s []byte) (dk, error) { k, err := mlkem.NewDecapsulationKey1024(s); return dk1024{k}, err },
		func(b []byte) (ek, error) { return mlkem.NewEncapsulationKey1024(b) }, mlkem.EncapsulationKeySize1024},
}

func TestAgainstGo(t *testing.T) {
	d := start(t)
	for _, l := range levels {
		for i := 0; i < 200; i++ {
			seed := make([]byte, 64)
			rand.Read(seed)
			goDK, err := l.newDK(seed)
			if err != nil {
				t.Fatal(err)
			}
			// Same seed, same encapsulation key.
			r := d.call(t, "keygen", l.n, seed)
			if r[0] != "0" || !bytes.Equal(unhex(t, r[1]), goDK.EncapsulationKey().Bytes()) {
				t.Fatalf("ML-KEM-%d keygen differs from Go", l.n)
			}
			// Go encapsulates, pqembed decapsulates.
			ss, ct := goDK.EncapsulationKey().Encapsulate()
			r = d.call(t, "decaps", l.n, seed, ct)
			if r[0] != "0" || !bytes.Equal(unhex(t, r[1]), ss) {
				t.Fatalf("ML-KEM-%d: pqembed decaps of Go ciphertext differs", l.n)
			}
			// pqembed encapsulates, Go decapsulates.
			coins := make([]byte, 32)
			rand.Read(coins)
			r = d.call(t, "encaps", l.n, goDK.EncapsulationKey().Bytes(), coins)
			if r[0] != "0" {
				t.Fatalf("ML-KEM-%d encaps failed", l.n)
			}
			got, err := goDK.Decapsulate(unhex(t, r[1]))
			if err != nil || !bytes.Equal(got, unhex(t, r[2])) {
				t.Fatalf("ML-KEM-%d: Go decaps of pqembed ciphertext differs", l.n)
			}
			// A tampered ciphertext: both implicitly reject to the same value.
			bad := unhex(t, r[1])
			bad[i%len(bad)] ^= 1
			goBad, _ := goDK.Decapsulate(bad)
			r = d.call(t, "decaps", l.n, seed, bad)
			if !bytes.Equal(unhex(t, r[1]), goBad) || bytes.Equal(goBad, got) {
				t.Fatalf("ML-KEM-%d implicit rejection differs", l.n)
			}
		}
	}
}

// An encapsulation key whose first coefficient is >= q must be refused
// (FIPS 203 section 7.2), as Go refuses it.
func TestRejectsBadEncapsulationKey(t *testing.T) {
	d := start(t)
	for _, l := range levels {
		seed := make([]byte, 64)
		rand.Read(seed)
		goDK, _ := l.newDK(seed)
		ekb := goDK.EncapsulationKey().Bytes()
		ekb[0], ekb[1] = 0xff, ekb[1]|0x0f // coefficient 0 = 0xfff > 3328
		if _, err := l.newEK(ekb); err == nil {
			t.Fatal("Go accepted the bad key; test is wrong")
		}
		r := d.call(t, "encaps", l.n, ekb, make([]byte, 32))
		if r[0] == "0" {
			t.Fatalf("ML-KEM-%d: pqembed encapsulated to an invalid key", l.n)
		}
		if strings.Trim(r[1], "0") != "" || strings.Trim(r[2], "0") != "" {
			t.Fatalf("ML-KEM-%d: outputs not zeroized on failure", l.n)
		}
	}
}
