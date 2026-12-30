# Binary repackaging only. Preserve the gateway and compressed UI files byte for byte.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none
%global _binary_payload w6.gzdio
%global _buildhost localhost
%global use_source_date_epoch_as_buildtime 1
%global clamp_mtime_to_source_date_epoch 1

Name: cheesewaf
Version: %{cw_version}
Release: 1
Summary: Web application firewall and management console
License: Apache-2.0
URL: https://github.com/LaokeQwQ/CheeseWAF
AutoReqProv: no
Requires: ca-certificates
Suggests: systemd >= 247

%description
CheeseWAF reverse proxy with a local management console.
The optional cheesewaf-pkg.service uses its own state directory.
Installation does not start the service or migrate existing installations.

%install
cp -a -- "$CW_PAYLOAD/usr" "$RPM_BUILD_ROOT/"

%files
%defattr(-,root,root,-)
/usr/bin/cheesewaf
/usr/lib/systemd/system/cheesewaf-pkg.service
/usr/share/cheesewaf/dist
/usr/share/cheesewaf/VERSION
/usr/share/cheesewaf/release.json
%dir /usr/share/doc/cheesewaf
%license /usr/share/doc/cheesewaf/copyright
