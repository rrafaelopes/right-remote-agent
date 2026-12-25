// Added by the Right Remote project on 2026-12-24.
// This file is part of a modified version of RustDesk, distributed under the
// AGPL-3.0 like the original.

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/models/platform_model.dart';

/// Set by the build when the portal's authorization replaces the password
/// (`rr_brand.rs`).
bool rrPasswordFree() =>
    bind.mainGetBuildinOption(key: 'rr-password-free') == 'Y';

const String rrPasswordFreeTip =
    'Este computador só é acessado pela equipe de suporte, com autorização '
    'registrada no portal. Não há senha de acesso.';

/// The machine as the support team sees it: its address on the network and
/// the name and group it has in the portal (`rr_device.rs`). Name and group
/// appear once the portal has answered a heartbeat.
class RrDeviceInfo extends StatefulWidget {
  final VoidCallback? onChanged;
  const RrDeviceInfo({Key? key, this.onChanged}) : super(key: key);

  @override
  State<RrDeviceInfo> createState() => _RrDeviceInfoState();
}

class _RrDeviceInfoState extends State<RrDeviceInfo> {
  static const _keys = ['rr-device-name', 'rr-device-group', 'rr-device-ipv4'];
  static const _labels = ['Computador', 'Grupo', 'IPv4', 'Versão'];
  List<String> _values = ['', '', '', ''];
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _values = _read();
    _timer = Timer.periodic(const Duration(seconds: 3), (_) {
      final values = _read();
      if (values.join('\n') != _values.join('\n')) {
        setState(() => _values = values);
        widget.onChanged?.call();
      }
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  List<String> _read() => [
        ..._keys.map((key) => bind.mainGetOptionSync(key: key).trim()),
        // Right Remote's own version (`rr_version.rs`), not RustDesk's.
        bind.mainGetBuildinOption(key: 'rr-version').trim(),
      ];

  @override
  Widget build(BuildContext context) {
    final color = Theme.of(context).textTheme.titleLarge?.color;
    final rows = <Widget>[];
    for (var i = 0; i < _values.length; i++) {
      if (_values[i].isEmpty) continue;
      rows.add(Padding(
        padding: const EdgeInsets.only(bottom: 8),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(_labels[i],
                style:
                    TextStyle(fontSize: 14, color: color?.withOpacity(0.5))),
            SelectableText(_values[i], style: const TextStyle(fontSize: 16)),
          ],
        ),
      ));
    }
    if (rows.isEmpty) return const Offstage();
    return Container(
      margin: const EdgeInsets.only(left: 20, right: 16, top: 13),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 2),
            child: Container(
                width: 2, height: 20, color: const Color(0xFF248751)),
          ),
          Expanded(
            child: Padding(
              padding: const EdgeInsets.only(left: 7),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: rows,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
