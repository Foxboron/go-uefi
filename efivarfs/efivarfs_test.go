package efivarfs_test

import (
	"errors"
	"os"
	"reflect"
	"testing"
	"testing/fstest"

	"github.com/foxboron/go-uefi/efi/efitest"
	"github.com/foxboron/go-uefi/efi/signature"
	"github.com/foxboron/go-uefi/efi/util"
	"github.com/foxboron/go-uefi/efivar"
	"github.com/foxboron/go-uefi/efivarfs"
	"github.com/foxboron/go-uefi/internal/certtest"

	. "github.com/foxboron/go-uefi/efivarfs/testfs"
)

var (
	sigdata = []signature.SignatureData{
		signature.SignatureData{Owner: util.EFIGUID{Data1: 0xc1095e1b, Data2: 0x8a3b, Data3: 0x4cf5, Data4: [8]uint8{0x9d, 0x4a, 0xaf, 0xc7, 0xd7, 0x5d, 0xca, 0x68}}, Data: []uint8{0x81, 0xb4, 0xd9, 0x69, 0x31, 0xbf, 0xd, 0x2, 0xfd, 0x91, 0xa6, 0x1e, 0x19, 0xd1, 0x4f, 0x1d, 0xa4, 0x52, 0xe6, 0x6d, 0xb2, 0x40, 0x8c, 0xa8, 0x60, 0x4d, 0x41, 0x1f, 0x92, 0x65, 0x9f, 0xa}},
		signature.SignatureData{Owner: util.EFIGUID{Data1: 0xc1095e1b, Data2: 0x8a3b, Data3: 0x4cf5, Data4: [8]uint8{0x9d, 0x4a, 0xaf, 0xc7, 0xd7, 0x5d, 0xca, 0x68}}, Data: []uint8{0x82, 0xb4, 0xd9, 0x69, 0x31, 0xbf, 0xd, 0x2, 0xfd, 0x91, 0xa6, 0x1e, 0x19, 0xd1, 0x4f, 0x1d, 0xa4, 0x52, 0xe6, 0x6d, 0xb2, 0x40, 0x8c, 0xa8, 0x60, 0x4d, 0x41, 0x1f, 0x92, 0x65, 0x9f, 0xa}},
		signature.SignatureData{Owner: util.EFIGUID{Data1: 0xc1095e1b, Data2: 0x8a3b, Data3: 0x4cf5, Data4: [8]uint8{0x9d, 0x4a, 0xaf, 0xc7, 0xd7, 0x5d, 0xca, 0x68}}, Data: []uint8{0x83, 0xb4, 0xd9, 0x69, 0x31, 0xbf, 0xd, 0x2, 0xfd, 0x91, 0xa6, 0x1e, 0x19, 0xd1, 0x4f, 0x1d, 0xa4, 0x52, 0xe6, 0x6d, 0xb2, 0x40, 0x8c, 0xa8, 0x60, 0x4d, 0x41, 0x1f, 0x92, 0x65, 0x9f, 0xa}},
	}
)

func TestGetSecureBootEfivar(t *testing.T) {
	efivarfs := NewTestFS().
		With(efitest.SetUpModeOff()).
		Open()
	ok, err := efivarfs.GetSetupMode()
	if err != nil {
		t.Fatalf("%v", err)
	}
	if ok != false {
		t.Fatalf("wrong")
	}
}

func TestGetSecureBootMode(t *testing.T) {
	tests := []struct {
		name     string
		fixtures []fstest.MapFS
		want     efivarfs.SecureBootMode
	}{
		// Valid combinations.
		{
			name:     "setup",
			fixtures: []fstest.MapFS{efitest.SetUpModeOn(), efitest.AuditModeOff(), efitest.DeployedModeOff()},
			want:     efivarfs.SecureBootSetup,
		},
		{
			name:     "audit",
			fixtures: []fstest.MapFS{efitest.SetUpModeOn(), efitest.AuditModeOn(), efitest.DeployedModeOff()},
			want:     efivarfs.SecureBootAudit,
		},
		{
			name:     "user",
			fixtures: []fstest.MapFS{efitest.SetUpModeOff(), efitest.AuditModeOff(), efitest.DeployedModeOff()},
			want:     efivarfs.SecureBootUser,
		},
		{
			name:     "deployed",
			fixtures: []fstest.MapFS{efitest.SetUpModeOff(), efitest.AuditModeOff(), efitest.DeployedModeOn()},
			want:     efivarfs.SecureBootDeployed,
		},

		// Combinations the UEFI specification doesn't define.
		{
			name:     "audit without setup",
			fixtures: []fstest.MapFS{efitest.SetUpModeOff(), efitest.AuditModeOn(), efitest.DeployedModeOff()},
			want:     efivarfs.SecureBootUnknown,
		},
		{
			name:     "setup and deployed",
			fixtures: []fstest.MapFS{efitest.SetUpModeOn(), efitest.AuditModeOff(), efitest.DeployedModeOn()},
			want:     efivarfs.SecureBootUnknown,
		},
		{
			name:     "audit and deployed",
			fixtures: []fstest.MapFS{efitest.SetUpModeOff(), efitest.AuditModeOn(), efitest.DeployedModeOn()},
			want:     efivarfs.SecureBootUnknown,
		},
		{
			name:     "setup, audit and deployed",
			fixtures: []fstest.MapFS{efitest.SetUpModeOn(), efitest.AuditModeOn(), efitest.DeployedModeOn()},
			want:     efivarfs.SecureBootUnknown,
		},

		// Firmware from before UEFI 2.5 has no AuditMode or DeployedMode.
		{
			name:     "setup before UEFI 2.5",
			fixtures: []fstest.MapFS{efitest.SetUpModeOn()},
			want:     efivarfs.SecureBootSetup,
		},
		{
			name:     "user before UEFI 2.5",
			fixtures: []fstest.MapFS{efitest.SetUpModeOff()},
			want:     efivarfs.SecureBootUser,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewTestFS().With(tt.fixtures...).Open().GetSecureBootMode()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("got mode %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGetSecureBootModeErrors(t *testing.T) {
	// These variables exist but don't have the required attributes, so reading
	// them fails with an error other than os.ErrNotExist.
	auditModeInvalid := fstest.MapFS{
		"/sys/firmware/efi/efivars/AuditMode-8be4df61-93ca-11d2-aa0d-00e098032b8c": {
			Data: []byte{0x0, 0x0, 0x0, 0x0, 0x0}},
	}
	deployedModeInvalid := fstest.MapFS{
		"/sys/firmware/efi/efivars/DeployedMode-8be4df61-93ca-11d2-aa0d-00e098032b8c": {
			Data: []byte{0x0, 0x0, 0x0, 0x0, 0x0}},
	}

	tests := []struct {
		name     string
		fixtures []fstest.MapFS
		wantErr  error
	}{
		{
			name:     "missing SetupMode",
			fixtures: []fstest.MapFS{efitest.AuditModeOff(), efitest.DeployedModeOff()},
			wantErr:  os.ErrNotExist,
		},
		{
			name:     "invalid AuditMode",
			fixtures: []fstest.MapFS{efitest.SetUpModeOff(), auditModeInvalid, efitest.DeployedModeOff()},
			wantErr:  efivarfs.ErrIncorrectAttributes,
		},
		{
			name:     "invalid DeployedMode",
			fixtures: []fstest.MapFS{efitest.SetUpModeOff(), efitest.AuditModeOff(), deployedModeInvalid},
			wantErr:  efivarfs.ErrIncorrectAttributes,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewTestFS().With(tt.fixtures...).Open().GetSecureBootMode()
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("got error %v, want %v", err, tt.wantErr)
			}
			if got != efivarfs.SecureBootUnknown {
				t.Errorf("got mode %v, want %v", got, efivarfs.SecureBootUnknown)
			}
		})
	}
}

func TestWriteSignatureDatabaseEfivar(t *testing.T) {
	efivarfs := NewTestFS().Open()

	// Write some test data
	var wsb signature.SignatureDatabase
	for _, sig := range sigdata {
		wsb.AppendSignature(signature.CERT_SHA256_GUID, &sig)
	}

	if err := efivarfs.WriteVar(efivar.Db, &wsb); err != nil {
		t.Fatalf("encountered error: %v", err)
	}

	var rsb signature.SignatureDatabase
	if err := efivarfs.GetVar(efivar.Db, &rsb); err != nil {
		t.Fatalf("encountered error: %v", err)
	}

	if !reflect.DeepEqual(wsb[0].Signatures, rsb[0].Signatures) {
		t.Fatalf("Not equal")
	}
}

func TestWriteSignatureDatabaseEfivarAuthedUpdate(t *testing.T) {
	efivarfs := NewTestFS().Open()

	cert, priv := certtest.MkCert(t)

	// Write some test data
	var wsb signature.SignatureDatabase
	for _, sig := range sigdata {
		wsb.AppendSignature(signature.CERT_SHA256_GUID, &sig)
	}

	err := efivarfs.WriteSignedUpdate(efivar.Db, &wsb, priv, cert)
	if err != nil {
		t.Fatal(err)
	}

	rsb, err := efivarfs.Getdb()
	if err != nil {
		t.Fatalf("encountered error: %v", err)
	}

	if !reflect.DeepEqual(wsb[0].Signatures, (*rsb)[0].Signatures) {
		t.Fatalf("Not equal")
	}
}

func TestGetBootOrder(t *testing.T) {
	efivarfs := NewTestFS().
		With(
			fstest.MapFS{
				"/sys/firmware/efi/efivars/BootOrder-8be4df61-93ca-11d2-aa0d-00e098032b8c": {Data: []byte{
					// 0001,2001,2002,2003,0000
					0x07, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x20, 0x02, 0x20, 0x03, 0x20, 0x00, 0x00,
				}},
			},
		).
		Open()
	entries := efivarfs.GetBootOrder()
	if len(entries) != 5 {
		t.Fatalf("incorrect number of boot entries")
	}
}

func TestGetBootEntry(t *testing.T) {
	efivarfs := NewTestFS().
		With(
			fstest.MapFS{
				"/sys/firmware/efi/efivars/BootOrder-8be4df61-93ca-11d2-aa0d-00e098032b8c": {Data: []byte{
					0x07, 0x00, 0x00, 0x00, 0x01, 0x00,
				}},
				"/sys/firmware/efi/efivars/Boot0001-8be4df61-93ca-11d2-aa0d-00e098032b8c": {Data: []byte{0x07, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x74, 0x00, 0x4c, 0x00, 0x69, 0x00, 0x6e, 0x00, 0x75, 0x00, 0x78, 0x00, 0x20, 0x00, 0x42, 0x00, 0x6f, 0x00, 0x6f, 0x00, 0x74, 0x00, 0x20, 0x00, 0x4d, 0x00, 0x61, 0x00, 0x6e, 0x00, 0x61, 0x00, 0x67, 0x00, 0x65, 0x00, 0x72, 0x00, 0x00, 0x00, 0x04, 0x01, 0x2a, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0xf8, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0xda, 0x34, 0xa8, 0x08, 0x99, 0xaa, 0x44, 0xb6, 0x7c, 0xd8, 0x06, 0x2c, 0x5a, 0x5c, 0x10, 0x02, 0x02, 0x04, 0x04, 0x46, 0x00, 0x5c, 0x00, 0x45, 0x00, 0x46, 0x00, 0x49, 0x00, 0x5c, 0x00, 0x73, 0x00, 0x79, 0x00, 0x73, 0x00, 0x74, 0x00, 0x65, 0x00, 0x6d, 0x00, 0x64, 0x00, 0x5c, 0x00, 0x73, 0x00, 0x79, 0x00, 0x73, 0x00, 0x74, 0x00, 0x65, 0x00, 0x6d, 0x00, 0x64, 0x00, 0x2d, 0x00, 0x62, 0x00, 0x6f, 0x00, 0x6f, 0x00, 0x74, 0x00, 0x78, 0x00, 0x36, 0x00, 0x34, 0x00, 0x2e, 0x00, 0x65, 0x00, 0x66, 0x00, 0x69, 0x00, 0x00, 0x00, 0x7f, 0xff, 0x04, 0x00}},
			},
		).
		Open()
	entry, err := efivarfs.GetBootEntry("Boot0001")
	if err != nil {
		t.Fatalf("%v", err)
	}
	if entry.Description != "Linux Boot Manager" {
		t.Fatalf("expected 'Linux Boot Manager' got '%s' instead", entry.Description)
	}

	if entry.FilePath[1].Format() != "File(\\EFI\\systemd\\systemd-bootx64.efi)" {
		t.Fatalf("expected filepath got '%s' instead", entry.FilePath[1].Format())
	}
}

func TestGetLoaderEntrySelected(t *testing.T) {
	efivarfs := NewTestFS().
		With(
			fstest.MapFS{
				"/sys/firmware/efi/efivars/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f": {Data: []byte{0x06, 0x00, 0x00, 0x00, 0x61, 0x00, 0x72, 0x00, 0x63, 0x00, 0x68, 0x00, 0x2d, 0x00, 0x6c, 0x00, 0x69, 0x00, 0x6e, 0x00, 0x75, 0x00, 0x78, 0x00, 0x2e, 0x00, 0x65, 0x00, 0x66, 0x00, 0x69, 0x00, 0x00, 0x00}},
			},
		).
		Open()
	entry, err := efivarfs.GetLoaderEntrySelected()
	if err != nil {
		t.Fatalf("%v", err)
	}

	if entry != "arch-linux.efi" {
		t.Fatalf("entry does not match the loader entry")
	}
}
