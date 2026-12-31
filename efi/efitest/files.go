package efitest

import "testing/fstest"

func SecureBootOff() fstest.MapFS {
	return fstest.MapFS{
		"/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c": {
			Data: []byte{0x6, 0x0, 0x0, 0x0, 0x0}},
	}
}

func SecureBootOn() fstest.MapFS {
	return fstest.MapFS{
		"/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c": {
			Data: []byte{0x6, 0x0, 0x0, 0x0, 0x1}},
	}
}

func SetUpModeOn() fstest.MapFS {
	return fstest.MapFS{
		"/sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c": {
			Data: []byte{0x6, 0x0, 0x0, 0x0, 0x1}},
	}
}

func SetUpModeOff() fstest.MapFS {
	return fstest.MapFS{
		"/sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c": {
			Data: []byte{0x6, 0x0, 0x0, 0x0, 0x0}},
	}
}

func AuditModeOn() fstest.MapFS {
	return fstest.MapFS{
		"/sys/firmware/efi/efivars/AuditMode-8be4df61-93ca-11d2-aa0d-00e098032b8c": {
			Data: []byte{0x6, 0x0, 0x0, 0x0, 0x1}},
	}
}

func AuditModeOff() fstest.MapFS {
	return fstest.MapFS{
		"/sys/firmware/efi/efivars/AuditMode-8be4df61-93ca-11d2-aa0d-00e098032b8c": {
			Data: []byte{0x6, 0x0, 0x0, 0x0, 0x0}},
	}
}

func DeployedModeOn() fstest.MapFS {
	return fstest.MapFS{
		"/sys/firmware/efi/efivars/DeployedMode-8be4df61-93ca-11d2-aa0d-00e098032b8c": {
			Data: []byte{0x6, 0x0, 0x0, 0x0, 0x1}},
	}
}

func DeployedModeOff() fstest.MapFS {
	return fstest.MapFS{
		"/sys/firmware/efi/efivars/DeployedMode-8be4df61-93ca-11d2-aa0d-00e098032b8c": {
			Data: []byte{0x6, 0x0, 0x0, 0x0, 0x0}},
	}
}
