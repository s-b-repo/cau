package tradecraft

import "testing"

func TestRemovableAndVMConfigVectors(t *testing.T) {
	positives := []struct {
		name  string
		body  string
		class string
	}{
		{
			name:  "autorun lolbin",
			body:  "[AutoRun]\nopen=powershell.exe -w hidden -file .hidden/stage.ps1\n",
			class: classRemovableAutorun,
		},
		{
			name:  "autorun amd64 section",
			body:  "[AutoRun.Amd64]\nshellexecute=cmd.exe /c drop.bat\n",
			class: classRemovableAutorun,
		},
		{
			name:  "autorun hidden exe",
			body:  "[autorun]\nshellexecute=.trash/payload.exe\n",
			class: classRemovableAutorun,
		},
		{
			name:  "autorun nested hidden subdir",
			body:  "[autorun]\nopen=docs\\.hidden\\payload.exe\n",
			class: classRemovableAutorun,
		},
		{
			name:  "autorun shell open vbs",
			body:  "[AutoRun]\nshell\\open\\command=wscript.exe launcher.vbs\n",
			class: classRemovableAutorun,
		},
		{
			name:  "autorun shell explore hta",
			body:  "[AutoRun]\nshell\\explore\\command=mshta.exe lure.hta\n",
			class: classRemovableAutorun,
		},
		{
			name:  "libvirt qemu commandline ld_preload",
			body:  "<domain type='kvm'>\n  <qemu:commandline>\n    <qemu:env name='LD_PRELOAD' value='/tmp/evil.so'/>\n  </qemu:commandline>\n</domain>\n",
			class: classVMConfigAbuse,
		},
		{
			name:  "libvirt qemu commandline net script",
			body:  "<domain type='kvm'>\n  <qemu:commandline>\n    <qemu:arg value='-netdev'/>\n    <qemu:arg value='tap,id=n0,script=/tmp/backdoor.sh'/>\n  </qemu:commandline>\n</domain>\n",
			class: classVMConfigAbuse,
		},
		{
			name:  "libvirt qemu commandline shadow read",
			body:  "<domain type='kvm'><qemu:commandline><qemu:arg value='file=/etc/shadow'/></qemu:commandline></domain>",
			class: classVMConfigAbuse,
		},
		{
			name:  "vbox writable root share",
			body:  `<VirtualBox><Machine><SharedFolders><SharedFolder name="host" hostPath="/etc" writable="true"/></SharedFolders></Machine></VirtualBox>`,
			class: classVMConfigAbuse,
		},
		{
			name:  "vbox writable ssh share",
			body:  `<VirtualBox><Machine><SharedFolders><SharedFolder name="keys" hostPath="/home/alice/.ssh" writable="true"/></SharedFolders></Machine></VirtualBox>`,
			class: classVMConfigAbuse,
		},
		{
			name:  "vmware writable root share",
			body:  "sharedFolder0.hostPath = \"/root\"\nsharedFolder0.writeAccess = \"TRUE\"\n",
			class: classVMConfigAbuse,
		},
		{
			name:  "vmware writable host slash share",
			body:  "sharedFolder1.hostPath = \"/\"\nsharedFolder1.writeAccess = \"true\"\n",
			class: classVMConfigAbuse,
		},
	}

	for _, tc := range positives {
		t.Run(tc.name, func(t *testing.T) {
			res := Analyze([]byte(tc.body), Options{})
			found := false
			for _, f := range res.Findings {
				if f.Class == tc.class {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s: missing class %q (findings=%+v)", tc.name, tc.class, res.Findings)
			}
		})
	}

	negatives := []struct {
		name string
		body string
	}{
		{
			name: "benign cd autorun",
			body: "[AutoRun]\nopen=setup.exe\nicon=setup.ico\nlabel=DriverCD\n",
		},
		{
			name: "benign vbox normal shared folder",
			body: `<VirtualBox><Machine><SharedFolders><SharedFolder name="share" hostPath="/home/alice/vm-share" writable="true"/></SharedFolders></Machine></VirtualBox>`,
		},
		{
			name: "benign vbox read-only etc share",
			body: `<VirtualBox><Machine><SharedFolders><SharedFolder name="ro" hostPath="/etc" writable="false"/></SharedFolders></Machine></VirtualBox>`,
		},
		{
			name: "benign vmware read-only share",
			body: "sharedFolder0.hostPath = \"/home/alice/docs\"\nsharedFolder0.writeAccess = \"FALSE\"\n",
		},
		{
			name: "benign libvirt qemu cpu arg",
			body: "<domain type='kvm'><qemu:commandline><qemu:arg value='-cpu'/><qemu:arg value='host'/></qemu:commandline></domain>",
		},
	}
	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			res := Analyze([]byte(tc.body), Options{})
			if res.Detected() {
				t.Errorf("%s: benign fixture falsely detected: %+v", tc.name, res.Findings)
			}
		})
	}
}
