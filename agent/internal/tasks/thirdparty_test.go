package tasks

import (
	"reflect"
	"testing"
)

func TestThirdPartyCommandSpecs(t *testing.T) {
	recipe := AppRecipe{
		AppKey: "testapp", FileName: "test.sh", RollbackMode: "script",
		SilentArgs: []string{"/S", "--quiet"}, UninstallArgs: []string{"--keep-config"},
	}
	spec, ok := thirdPartySpec("linux", "/tmp/thirdparty/testapp-1.2.0.sh", recipe, false)
	if !ok || spec.name != "/bin/sh" || !reflect.DeepEqual(spec.args, []string{"/tmp/thirdparty/testapp-1.2.0.sh", "/S", "--quiet"}) {
		t.Fatalf("linux script install spec = %+v ok=%v", spec, ok)
	}
	spec, ok = thirdPartySpec("linux", "/tmp/thirdparty/testapp-1.2.0.sh", recipe, true)
	if !ok || spec.name != "/bin/sh" || !reflect.DeepEqual(spec.args, []string{"/tmp/thirdparty/testapp-1.2.0.sh", "rollback", "--keep-config"}) {
		t.Fatalf("linux script rollback spec = %+v ok=%v", spec, ok)
	}
	spec, ok = thirdPartySpec("windows", `C:\cache\app-2.0.msi`, AppRecipe{AppKey: "testapp", RollbackMode: "msi", SilentArgs: []string{"PROPERTY=1"}}, false)
	if !ok || spec.name != "msiexec.exe" || !reflect.DeepEqual(spec.args, []string{"/i", `C:\cache\app-2.0.msi`, "/qn", "/norestart", "PROPERTY=1"}) {
		t.Fatalf("windows msi install spec = %+v ok=%v", spec, ok)
	}
	spec, ok = thirdPartySpec("windows", `C:\cache\app-2.0.msi`, AppRecipe{AppKey: "testapp", RollbackMode: "msi", UninstallArgs: []string{"REBOOT=ReallySuppress"}}, true)
	if !ok || spec.name != "msiexec.exe" || !reflect.DeepEqual(spec.args, []string{"/x", `C:\cache\app-2.0.msi`, "/qn", "/norestart", "REBOOT=ReallySuppress"}) {
		t.Fatalf("windows msi rollback spec = %+v ok=%v", spec, ok)
	}
	if _, ok := thirdPartySpec("darwin", "/tmp/App.pkg", AppRecipe{AppKey: "testapp"}, true); ok {
		t.Fatal("macOS pkg rollback must be unsupported rather than guessed")
	}
	if _, ok := thirdPartySpec("windows", `C:\cache\app.exe`, AppRecipe{AppKey: "testapp"}, true); ok {
		t.Fatal("windows exe rollback must be unsupported rather than guessed")
	}
}
