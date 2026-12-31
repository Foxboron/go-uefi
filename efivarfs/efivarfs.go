package efivarfs

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/foxboron/go-uefi/efi/device"
	"github.com/foxboron/go-uefi/efi/signature"
	"github.com/foxboron/go-uefi/efivar"
)

// This is the high-level abstraction of efivarfs. It gives you the easy
// variable access and auxillary functions you should expect from a library like
// this.

type Efivarfs struct {
	EFIVars
}

// SecureBootMode is one of the modes in the UEFI specification, section 32.3.
type SecureBootMode int

const (
	// SecureBootUnknown is an unsupported combination of mode variables.
	SecureBootUnknown SecureBootMode = iota
	// SecureBootSetup has no Platform Key enrolled: the Secure Boot keys can
	// be changed without authentication.
	SecureBootSetup
	// SecureBootAudit has no Platform Key enrolled: images are verified and
	// the results logged, but failures don't prevent them from running.
	SecureBootAudit
	// SecureBootUser has a Platform Key enrolled: key changes must be signed,
	// but the boot loader can still switch to audit or deployed mode.
	SecureBootUser
	// SecureBootDeployed is user mode locked down: the mode variables are
	// read-only, and leaving it requires deleting the Platform Key or a
	// platform-specific method.
	SecureBootDeployed
)

// String returns a string representing the secure boot mode the system is in.
func (m SecureBootMode) String() string {
	switch m {
	case SecureBootSetup:
		return "setup"
	case SecureBootAudit:
		return "audit"
	case SecureBootUser:
		return "user"
	case SecureBootDeployed:
		return "deployed"
	}
	return "unknown"
}

func Open(e EFIVars) *Efivarfs {
	return &Efivarfs{e}
}

func (e *Efivarfs) GetPK() (*signature.SignatureDatabase, error) {
	var rsb signature.SignatureDatabase
	if err := e.GetVar(efivar.PK, &rsb); err != nil {
		return nil, err
	}
	return &rsb, nil
}

func (e *Efivarfs) GetSetupMode() (bool, error) {
	var rsb efibool
	if err := e.GetVar(efivar.SetupMode, &rsb); err != nil {
		return false, err
	}
	return (bool)(rsb), nil
}

func (e *Efivarfs) GetDeployedMode() (bool, error) {
	var rsb efibool
	if err := e.GetVar(efivar.DeployedMode, &rsb); err != nil {
		return false, err
	}
	return (bool)(rsb), nil
}

func (e *Efivarfs) GetAuditMode() (bool, error) {
	var rsb efibool
	if err := e.GetVar(efivar.AuditMode, &rsb); err != nil {
		return false, err
	}
	return (bool)(rsb), nil
}

func (e *Efivarfs) GetSecureBoot() (bool, error) {
	var rsb efibool
	if err := e.GetVar(efivar.SecureBoot, &rsb); err != nil {
		return false, err
	}
	return (bool)(rsb), nil
}

// GetSecureBootMode returns the secure boot mode the system is in.
// SecureBootUnknown is returned without an error when a combination is not
// in the spec.
func (e *Efivarfs) GetSecureBootMode() (SecureBootMode, error) {
	setupMode, err := e.GetSetupMode()
	if err != nil {
		return SecureBootUnknown, err
	}

	auditMode, err := e.GetAuditMode()
	// audit mode is not available on firmware from before UEFI 2.5
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return SecureBootUnknown, err
	}

	deployedMode, err := e.GetDeployedMode()
	// deployed mode is not available on firmware from before UEFI 2.5
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return SecureBootUnknown, err
	}

	switch {
	case setupMode && !auditMode && !deployedMode:
		return SecureBootSetup, nil
	case setupMode && auditMode && !deployedMode:
		return SecureBootAudit, nil
	case !setupMode && !auditMode && !deployedMode:
		return SecureBootUser, nil
	case !setupMode && !auditMode && deployedMode:
		return SecureBootDeployed, nil
	default:
		return SecureBootUnknown, nil
	}
}

func (e *Efivarfs) GetKEK() (*signature.SignatureDatabase, error) {
	var rsb signature.SignatureDatabase
	if err := e.GetVar(efivar.KEK, &rsb); err != nil {
		return nil, err
	}
	return &rsb, nil
}

func (e *Efivarfs) Getdb() (*signature.SignatureDatabase, error) {
	var rsb signature.SignatureDatabase
	if err := e.GetVar(efivar.Db, &rsb); err != nil {
		return nil, err
	}
	return &rsb, nil
}

func (e *Efivarfs) Getdbx() (*signature.SignatureDatabase, error) {
	var rsb signature.SignatureDatabase
	if err := e.GetVar(efivar.Dbx, &rsb); err != nil {
		return nil, err
	}
	return &rsb, nil
}

// Writes a signed variable update
func (e *Efivarfs) WriteSignedUpdate(v efivar.Efivar, m efivar.Marshallable, key crypto.Signer, cert *x509.Certificate) error {
	// The reason why we do this is because we are wrapping a bytes.Butter in a
	// marshaller interface to pass through the layers
	// I haven't decided if this is.. elegant or not.
	_, marshal, err := signature.SignEFIVariable(v, m, key, cert)
	if err != nil {
		return err
	}

	return e.WriteVar(v, marshal)
}

func (e *Efivarfs) GetBootEntry(option string) (*device.EFILoadOption, error) {
	var rsb device.EFILoadOption
	entry := efivar.BootEntry
	entry.Name = option
	if err := e.GetVar(entry, &rsb); err != nil {
		return nil, err
	}
	return &rsb, nil
}

type bootorder []string

func (bo *bootorder) Unmarshal(b *bytes.Buffer) error {
	for i := 0; b.Len() != 0; i += 2 {
		sec := make([]byte, 2)
		b.Read(sec)
		val := binary.BigEndian.Uint16([]byte{sec[1], sec[0]})
		*bo = append(*bo, fmt.Sprintf("Boot%04X", val))
	}
	return nil
}

func (e *Efivarfs) GetBootOrder() []string {
	var rsb bootorder
	if err := e.GetVar(efivar.BootOrder, &rsb); err != nil {
		return nil
	}
	return rsb
}

func (e *Efivarfs) GetLoaderEntrySelected() (string, error) {
	var rsb efivar.Efistring
	if err := e.GetVar(efivar.LoaderEntrySelected, &rsb); err != nil {
		return "", err
	}
	return string(rsb), nil
}
