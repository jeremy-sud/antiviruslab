%global unit_dir %{?_unitdir}%{!?_unitdir:/lib/systemd/system}
%global doc_dir %{_datadir}/doc/aegis-edr

Name:           aegis-edr
Version:        %{pkg_version}
Release:        1%{?dist}
Summary:        Aegis EDR open-source Antivirus & Endpoint Detection Engine
License:        Apache-2.0
URL:            https://github.com/jeremy-sud/antiviruslab

%description
Aegis EDR (AntivirusLab) is a pure-Rust, memory-safe, Apache-2.0 licensed
antivirus and EDR engine featuring YARA-X signatures, ELF/PE/Mach-O structural
analysis, ChaCha20-Poly1305 encrypted quarantine, Linux fanotify protection,
behavioral correlation, and a lightweight local web interface (av-ui).

%install
mkdir -p %{buildroot}%{_bindir}
mkdir -p %{buildroot}%{_sysconfdir}/aegis
mkdir -p %{buildroot}%{_datadir}/aegis/rules
mkdir -p %{buildroot}%{unit_dir}
mkdir -p %{buildroot}%{doc_dir}
mkdir -p %{buildroot}%{_sharedstatedir}/aegis/quarantine

install -m 0755 %{bin_dir}/av-cli %{buildroot}%{_bindir}/av-cli
install -m 0755 %{bin_dir}/av-daemon %{buildroot}%{_bindir}/av-daemon
install -m 0755 %{bin_dir}/av-ui %{buildroot}%{_bindir}/av-ui
install -m 0644 %{repo_root}/deploy/aegis.toml %{buildroot}%{_sysconfdir}/aegis/aegis.toml
install -m 0644 %{repo_root}/deploy/aegis-edr.service %{buildroot}%{unit_dir}/aegis-edr.service
install -m 0644 %{repo_root}/LICENSE %{buildroot}%{doc_dir}/LICENSE
install -m 0644 %{repo_root}/NOTICE %{buildroot}%{doc_dir}/NOTICE
install -m 0644 %{repo_root}/README.md %{buildroot}%{doc_dir}/README.md
install -m 0644 %{repo_root}/CHANGELOG.md %{buildroot}%{doc_dir}/CHANGELOG.md
cp -r %{repo_root}/rules/. %{buildroot}%{_datadir}/aegis/rules/

%post
mkdir -p /var/lib/aegis/quarantine /etc/aegis/rules
chmod 0700 /var/lib/aegis/quarantine
if [ -d /usr/share/aegis/rules ] && [ -z "$(ls -A /etc/aegis/rules 2>/dev/null)" ]; then
    cp -r /usr/share/aegis/rules/. /etc/aegis/rules/
fi
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi

%preun
if [ "$1" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop aegis-edr.service || true
    systemctl disable aegis-edr.service || true
fi

%files
%{_bindir}/av-cli
%{_bindir}/av-daemon
%{_bindir}/av-ui
%config(noreplace) %{_sysconfdir}/aegis/aegis.toml
%{_datadir}/aegis/rules
%{unit_dir}/aegis-edr.service
%{doc_dir}
%dir %attr(0700,root,root) %{_sharedstatedir}/aegis/quarantine
