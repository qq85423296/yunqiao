#!/usr/bin/env python3
"""Validate the Windows connector source package without pretending to build MSI."""
import json
import pathlib
import xml.etree.ElementTree as ET

root = pathlib.Path(__file__).resolve().parents[1]
package = root / "packaging/windows/connector"
manifest = json.loads((package / "manifest.json").read_text())
assert manifest["role"] == "connector"
assert manifest["platform"] == "windows" and manifest["architecture"] == "amd64"
assert manifest["wix_sdk"] == "4.0.6"
assert manifest["build_status"] == "source_only_not_msi_verified"
expected = {"bin/yunqiao-connector.exe", "bin/frpc.exe", "LICENSE", "NOTICE"}
assert set(manifest["files"]) == expected
for relative in ["LICENSE", "NOTICE", "YunqiaoConnector.wixproj", "YunqiaoConnector.wxs"]:
    assert (package / relative).is_file(), relative

project = ET.parse(package / "YunqiaoConnector.wixproj").getroot()
assert project.attrib["Sdk"] == "WixToolset.Sdk/4.0.6"
ns = {"w": "http://wixtoolset.org/schemas/v4/wxs"}
wxs = ET.parse(package / "YunqiaoConnector.wxs")
service = wxs.find(".//w:ServiceInstall", ns)
control = wxs.find(".//w:ServiceControl", ns)
assert service is not None and control is not None
assert service.attrib["Name"] == "YunqiaoConnector"
assert service.attrib["Account"] == "LocalService"
assert service.attrib["ServiceSid"] == "restricted"
assert "C:\\ProgramData\\Yunqiao\\Connector" in service.attrib["Arguments"]
assert control.attrib["Stop"] == "both" and control.attrib["Remove"] == "uninstall" and control.attrib["Wait"] == "yes"
files = [node.attrib["Source"] for node in wxs.findall(".//w:File", ns)]
assert set(files) == {"bin\\yunqiao-connector.exe", "bin\\frpc.exe", "LICENSE", "NOTICE"}
assert not any("manager" in value.lower() or "frps" in value.lower() for value in files)
permissions = wxs.findall(".//w:CreateFolder/w:PermissionEx", ns)
assert {node.attrib["User"] for node in permissions} == {"SYSTEM", "Administrators", "NT SERVICE\\YunqiaoConnector"}
print("Windows connector source package: XML/manifest/role/ACL checks passed; MSI build not run")
