// Added by the Right Remote project on 2026-12-24.
// This file is part of a modified version of RustDesk, distributed under the
// AGPL-3.0 like the original.

import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/utils/multi_window_manager.dart';

/// The technician's application (`RR_FLAVOR=tecnico`, see `rr_brand.rs`).
bool rrIsTechnician() =>
    bind.mainGetBuildinOption(key: 'rr-flavor') == 'tecnico';

/// "Abrir no aplicativo": a link from the portal carries a single-use code,
/// which Rust exchanges for the session (`rr_link.rs`). Returns whether the
/// link was one of these. Any other link goes on to the usual handler, and
/// Rust refuses a session the portal did not open.
bool rrHandleLink({List<String>? cmdArgs, Uri? uri, String? uriString}) {
  if (!rrIsTechnician()) return false;
  var link = uri?.toString() ?? uriString;
  if (link == null && cmdArgs != null && cmdArgs.isNotEmpty) {
    link = cmdArgs[0];
  }
  if (link == null || !link.startsWith(bind.mainUriPrefixSync())) {
    return false;
  }
  if (Uri.tryParse(link)?.host != 'abrir') return false;
  _open(link);
  return true;
}

Future<void> _open(String link) async {
  var error = 'Não foi possível abrir o atendimento.';
  try {
    final res = jsonDecode(await bind.mainRrOpenLink(link: link));
    final id = res['id'];
    if (id is String && id.isNotEmpty) {
      await rustDeskWinManager.newRemoteDesktop(id);
      return;
    }
    final message = res['error'];
    if (message is String && message.isNotEmpty) error = message;
  } catch (e) {
    debugPrint('rrHandleLink: $e');
  }
  showToast(error);
}

/// The technician's home window has nowhere to type an ID: sessions start in
/// the portal.
class RrTechnicianPane extends StatelessWidget {
  const RrTechnicianPane({Key? key}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context).textTheme;
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(32),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Icon(Icons.open_in_new, size: 40, color: Color(0xFF248751)),
            const SizedBox(height: 16),
            Text('Atendimentos começam pelo portal',
                textAlign: TextAlign.center, style: theme.titleLarge),
            const SizedBox(height: 8),
            Text(
                'Entre no portal, escolha a máquina e clique em '
                '"Abrir no aplicativo". Este aplicativo não conecta por ID '
                'nem por senha.',
                textAlign: TextAlign.center,
                style: theme.bodyMedium),
          ],
        ),
      ),
    );
  }
}
