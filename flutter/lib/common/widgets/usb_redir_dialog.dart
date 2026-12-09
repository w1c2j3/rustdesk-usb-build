import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/models/model.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:get/get.dart';

class _UsbDeviceItem {
  final String busId;
  final String displayName;
  final int vendorId;
  final int productId;
  final String speed;
  final String status;
  final int? channelId;
  final int? rhport;
  final bool allowed;
  final bool hardBlocked;
  final String recommendation;
  final String safetyReason;

  const _UsbDeviceItem({
    required this.busId,
    required this.displayName,
    required this.vendorId,
    required this.productId,
    required this.speed,
    required this.status,
    required this.channelId,
    required this.rhport,
    required this.allowed,
    required this.hardBlocked,
    required this.recommendation,
    required this.safetyReason,
  });

  factory _UsbDeviceItem.fromJson(Map<String, dynamic> json) {
    final chRaw = json['channel_id'];
    final portRaw = json['rhport'];
    return _UsbDeviceItem(
      busId: (json['bus_id'] ?? '').toString(),
      displayName: (json['display_name'] ?? 'USB Device').toString(),
      vendorId: (json['vendor_id'] is num) ? (json['vendor_id'] as num).toInt() : 0,
      productId:
          (json['product_id'] is num) ? (json['product_id'] as num).toInt() : 0,
      speed: (json['speed'] ?? '').toString(),
      status: (json['status'] ?? 'available').toString(),
      channelId: (chRaw is num) ? chRaw.toInt() : null,
      rhport: (portRaw is num) ? portRaw.toInt() : null,
      allowed: json['allowed'] == true,
      hardBlocked: json['hard_blocked'] == true,
      recommendation: (json['recommendation'] ?? '').toString(),
      safetyReason: (json['safety_reason'] ?? '').toString(),
    );
  }

  String get vidPid {
    final vid = vendorId.toRadixString(16).padLeft(4, '0');
    final pid = productId.toRadixString(16).padLeft(4, '0');
    return '$vid:$pid';
  }
}

void showUsbRedirDialog(BuildContext context, FFI ffi) {
  final manualRefresh = 0.obs;
  ffi.dialogManager.show(
    (setState, close, dialogContext) {
      return CustomAlertDialog(
        title: Row(
          children: [
            const Icon(Icons.usb, size: 20),
            const SizedBox(width: 8),
            Expanded(
              child: Text(translate('USB redirection')),
            ),
            IconButton(
              tooltip: translate('Refresh'),
              onPressed: () => manualRefresh.value++,
              icon: const Icon(Icons.refresh, size: 18),
            ),
          ],
        ),
        contentBoxConstraints: const BoxConstraints(
          minWidth: 520,
          maxWidth: 640,
        ),
        content: _UsbRedirDialogBody(
          ffi: ffi,
          manualRefresh: manualRefresh,
        ),
        actions: [
          dialogButton(
            'Refresh',
            onPressed: () => manualRefresh.value++,
            isOutline: true,
          ),
          dialogButton(
            'Close',
            onPressed: close,
          ),
        ],
        onCancel: close,
      );
    },
    tag: 'usb_redir',
    clickMaskDismiss: true,
    backDismiss: true,
  );
}

class _UsbRedirDialogBody extends StatefulWidget {
  final FFI ffi;
  final RxInt manualRefresh;

  const _UsbRedirDialogBody({
    required this.ffi,
    required this.manualRefresh,
  });

  @override
  State<_UsbRedirDialogBody> createState() => _UsbRedirDialogBodyState();
}

class _UsbRedirDialogBodyState extends State<_UsbRedirDialogBody> {
  Worker? _eventWorker;
  Worker? _refreshWorker;
  String _backend = '';
  bool _stubSupported = false;
  bool _peerSupported = false;
  String _listError = '';
  List<_UsbDeviceItem> _devices = const [];
  final Set<String> _pendingBusIds = <String>{};
  _UsbDeviceItem? _pendingUnsafeConfirm;
  String _bannerMessage = '';
  bool _bannerIsError = false;

  @override
  void initState() {
    super.initState();
    _refreshState();
    _eventWorker = ever<int>(widget.ffi.ffiModel.usbRedirVersion, (_) {
      if (!mounted) return;
      _handleLatestEvent();
    });
    _refreshWorker = ever<int>(widget.manualRefresh, (_) {
      if (!mounted) return;
      _refreshState();
    });
  }

  @override
  void dispose() {
    _eventWorker?.dispose();
    _refreshWorker?.dispose();
    super.dispose();
  }

  void _handleLatestEvent() {
    final evt = widget.ffi.ffiModel.lastUsbRedirEvent;
    String bannerMsg = _bannerMessage;
    bool bannerErr = _bannerIsError;
    if (evt != null) {
      final type = (evt['type'] ?? '').toString();
      final busId = (evt['bus_id'] ?? '').toString();
      if (busId.isNotEmpty) {
        _pendingBusIds.remove(busId);
      }
      if (type == 'attached') {
        final ok = evt['success'] == true;
        final msg = (evt['message'] ?? '').toString();
        final rhport = evt['rhport'];
        if (ok) {
          bannerMsg = 'Attached $busId to remote USB port #$rhport.';
          bannerErr = false;
        } else {
          bannerMsg =
              msg.isNotEmpty ? msg : 'Remote host rejected USB attach ($busId).';
          bannerErr = true;
        }
      } else if (type == 'detached') {
        final reason = (evt['reason'] ?? '').toString();
        bannerMsg = reason.isNotEmpty
            ? 'Detached $busId: $reason'
            : 'Detached $busId.';
        bannerErr = false;
      } else if (type == 'error') {
        final msg = (evt['message'] ?? '').toString();
        bannerMsg = msg.isNotEmpty ? msg : 'USB redirection error.';
        bannerErr = true;
      } else if (type == 'peer_support') {
        final supported = evt['supported'] == true;
        bannerMsg = supported
            ? 'Remote host USB redirection is ready.'
            : 'Remote host USB redirection is unavailable.';
        bannerErr = !supported;
      }
    }
    _refreshState(bannerMessage: bannerMsg, bannerIsError: bannerErr);
  }

  void _refreshState({String? bannerMessage, bool? bannerIsError}) {
    String backend = _backend;
    bool stubSupported = _stubSupported;
    bool peerSupported = _peerSupported;
    String listError = '';
    List<_UsbDeviceItem> devices = const [];

    try {
      final raw = bind.sessionGetCommonSync(
        sessionId: widget.ffi.sessionId,
        key: 'usb_redir_state',
        param: '',
      );
      if (raw != null && raw.isNotEmpty) {
        final decoded = jsonDecode(raw);
        if (decoded is Map<String, dynamic>) {
          backend = (decoded['backend'] ?? '').toString();
          stubSupported = decoded['stub_supported'] == true;
          peerSupported = decoded['peer_supported'] == true;
          listError = (decoded['error'] ?? '').toString();
          final rawDevices = decoded['devices'];
          if (rawDevices is List) {
            devices = rawDevices
                .whereType<Map>()
                .map((e) =>
                    _UsbDeviceItem.fromJson(Map<String, dynamic>.from(e)))
                .toList();
          }
        }
      }
    } catch (e) {
      listError = 'Failed to query local USB devices: $e';
    }

    // Clear optimistic pending badges once state reflects attached/attaching/gone.
    final presentBusIds = devices.map((d) => d.busId).toSet();
    _pendingBusIds.removeWhere((id) =>
        !presentBusIds.contains(id) ||
        devices.any((d) => d.busId == id && d.status != 'available'));

    if (!mounted) return;
    setState(() {
      _backend = backend;
      _stubSupported = stubSupported;
      _peerSupported = peerSupported;
      _listError = listError;
      _devices = devices;
      if (bannerMessage != null) {
        _bannerMessage = bannerMessage;
      }
      if (bannerIsError != null) {
        _bannerIsError = bannerIsError;
      }
    });
  }

  Future<void> _attach(_UsbDeviceItem dev, {bool forceUnsafe = false}) async {
    setState(() {
      _pendingUnsafeConfirm = null;
      _pendingBusIds.add(dev.busId);
      _bannerMessage = 'Attaching ${dev.displayName} (${dev.busId})...';
      _bannerIsError = false;
    });
    try {
      await bind.sessionSetCommon(
        sessionId: widget.ffi.sessionId,
        key: 'usb_redir_action',
        value: jsonEncode({
          'action': 'attach',
          'bus_id': dev.busId,
          'force_unsafe': forceUnsafe,
        }),
      );
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _pendingBusIds.remove(dev.busId);
        _bannerMessage = 'Failed to send attach request: $e';
        _bannerIsError = true;
      });
    }
  }

  Future<void> _detach(_UsbDeviceItem dev) async {
    final chId = dev.channelId;
    if (chId == null) return;
    setState(() {
      _bannerMessage = 'Detaching ${dev.displayName}...';
      _bannerIsError = false;
    });
    try {
      await bind.sessionSetCommon(
        sessionId: widget.ffi.sessionId,
        key: 'usb_redir_action',
        value: jsonEncode({
          'action': 'detach',
          'channel_id': chId,
          'reason': 'Detached by user',
        }),
      );
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _bannerMessage = 'Failed to send detach request: $e';
        _bannerIsError = true;
      });
    }
  }

  Widget _buildStatusPill(
      BuildContext context, String label, Color color, IconData icon) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      decoration: BoxDecoration(
        color: color.withOpacity(0.12),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: color.withOpacity(0.4)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 14, color: color),
          const SizedBox(width: 5),
          Text(
            label,
            style: Theme.of(context).textTheme.bodySmall?.copyWith(
                  color: color,
                  fontWeight: FontWeight.w600,
                ),
          ),
        ],
      ),
    );
  }

  Widget _buildBanner(BuildContext context, String text, Color color,
      {IconData icon = Icons.info_outline}) {
    return Container(
      width: double.infinity,
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: color.withOpacity(0.10),
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: color.withOpacity(0.35)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, size: 16, color: color),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              text,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: color,
                  ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildUnsafeConfirmCard(BuildContext context, _UsbDeviceItem dev) {
    return Container(
      width: double.infinity,
      margin: const EdgeInsets.only(bottom: 10),
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: Colors.orange.withOpacity(0.12),
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: Colors.orange.withOpacity(0.5)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            'Warning: ${dev.displayName} (${dev.vidPid})',
            style: Theme.of(context)
                .textTheme
                .bodyMedium
                ?.copyWith(fontWeight: FontWeight.w600, color: Colors.orange),
          ),
          const SizedBox(height: 4),
          Text(
            dev.safetyReason.isNotEmpty
                ? dev.safetyReason
                : 'Redirecting this device may disconnect your local input or network.',
            style: Theme.of(context).textTheme.bodySmall,
          ),
          const SizedBox(height: 8),
          Row(
            mainAxisAlignment: MainAxisAlignment.end,
            children: [
              TextButton(
                onPressed: () {
                  setState(() => _pendingUnsafeConfirm = null);
                },
                child: Text(translate('Cancel')),
              ),
              const SizedBox(width: 8),
              ElevatedButton(
                style: ElevatedButton.styleFrom(
                  backgroundColor: Colors.orange,
                  foregroundColor: Colors.white,
                ),
                onPressed: () =>
                    unawaited(_attach(dev, forceUnsafe: true)),
                child: const Text('Force Attach'),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildDeviceRow(BuildContext context, _UsbDeviceItem dev) {
    final isAttached = dev.status == 'attached';
    final isAttaching =
        dev.status == 'attaching' || _pendingBusIds.contains(dev.busId);
    final canAttach = _stubSupported && _peerSupported && !dev.hardBlocked;

    final subtitleParts = <String>[
      dev.vidPid,
      dev.busId,
      if (dev.speed.isNotEmpty) dev.speed,
      if (isAttached && dev.rhport != null) 'Remote Port #${dev.rhport}',
    ];

    String? hintText;
    Color hintColor = Colors.grey;
    if (dev.hardBlocked) {
      hintText = dev.safetyReason.isNotEmpty
          ? dev.safetyReason
          : 'Blocked (USB Hub)';
      hintColor = Colors.red;
    } else if (!dev.allowed) {
      hintText = dev.safetyReason.isNotEmpty
          ? dev.safetyReason
          : 'Requires force attach';
      hintColor = Colors.orange;
    } else if (dev.recommendation == 'virtual_drive_fast_path') {
      hintText = 'Tip: RustDesk File Transfer is faster for storage drives';
      hintColor = Colors.blueGrey;
    } else if (dev.recommendation == 'virtual_media_fast_path') {
      hintText = 'Tip: Built-in audio/camera redirection uses less bandwidth';
      hintColor = Colors.blueGrey;
    }

    Widget actionWidget;
    if (isAttached) {
      actionWidget = OutlinedButton(
        onPressed: dev.channelId != null ? () => unawaited(_detach(dev)) : null,
        child: const Text('Detach'),
      );
    } else if (isAttaching) {
      actionWidget = Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          const SizedBox(
            width: 14,
            height: 14,
            child: CircularProgressIndicator(strokeWidth: 2),
          ),
          const SizedBox(width: 6),
          Text(
            'Attaching...',
            style: Theme.of(context).textTheme.bodySmall,
          ),
        ],
      );
    } else if (dev.hardBlocked) {
      actionWidget = Tooltip(
        message: dev.safetyReason.isNotEmpty
            ? dev.safetyReason
            : 'Device cannot be redirected',
        child: const OutlinedButton(
          onPressed: null,
          child: Text('Blocked'),
        ),
      );
    } else {
      actionWidget = ElevatedButton(
        onPressed: canAttach
            ? () {
                if (!dev.allowed) {
                  setState(() => _pendingUnsafeConfirm = dev);
                } else {
                  unawaited(_attach(dev));
                }
              }
            : null,
        child: Text(dev.allowed ? 'Attach' : 'Attach...'),
      );
    }

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        border: Border(
          bottom: BorderSide(
            color: Theme.of(context).dividerColor.withOpacity(0.5),
          ),
        ),
      ),
      child: Row(
        children: [
          Icon(
            Icons.usb,
            color: isAttached
                ? Colors.green
                : (dev.hardBlocked
                    ? Colors.grey
                    : Theme.of(context).colorScheme.primary),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  dev.displayName,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: Theme.of(context)
                      .textTheme
                      .bodyMedium
                      ?.copyWith(fontWeight: FontWeight.w600),
                ),
                const SizedBox(height: 2),
                Text(
                  subtitleParts.join(' · '),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: Theme.of(context).textTheme.bodySmall,
                ),
                if (hintText != null) ...[
                  const SizedBox(height: 2),
                  Text(
                    hintText,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                          color: hintColor,
                          fontSize: 11,
                        ),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(width: 10),
          actionWidget,
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final localDriverHint = isWindows
        ? 'Local USB stub driver (UsbDk) was not detected. Install UsbDk on this machine to capture local USB devices.'
        : 'Local Linux usbfs (/dev/bus/usb) is unavailable or lacks read/write permissions.';
    const remoteDriverHint =
        'Remote host VHCI driver (usbip-win2 on Windows or vhci_hcd on Linux) is not ready, or remote host does not support USB redirection. Also make sure "Allow USB redirection" is enabled in remote Security -> Permissions.';

    return SizedBox(
      width: 560,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Wrap(
            spacing: 8,
            runSpacing: 6,
            children: [
              _buildStatusPill(
                context,
                'Local: ${_backend.isNotEmpty ? _backend : "unknown"} ${_stubSupported ? "ready" : "missing"}',
                _stubSupported ? Colors.green : Colors.orange,
                _stubSupported
                    ? Icons.check_circle_outline
                    : Icons.warning_amber,
              ),
              _buildStatusPill(
                context,
                'Remote VHCI: ${_peerSupported ? "ready" : "unavailable"}',
                _peerSupported ? Colors.green : Colors.orange,
                _peerSupported
                    ? Icons.check_circle_outline
                    : Icons.warning_amber,
              ),
            ],
          ),
          const SizedBox(height: 10),
          if (!_stubSupported)
            _buildBanner(context, localDriverHint, Colors.orange,
                icon: Icons.warning_amber),
          if (!_peerSupported)
            _buildBanner(context, remoteDriverHint, Colors.orange,
                icon: Icons.info_outline),
          if (_listError.isNotEmpty)
            _buildBanner(context, _listError, Colors.red,
                icon: Icons.error_outline),
          if (_bannerMessage.isNotEmpty)
            _buildBanner(
              context,
              _bannerMessage,
              _bannerIsError ? Colors.red : Colors.green,
              icon: _bannerIsError
                  ? Icons.error_outline
                  : Icons.check_circle_outline,
            ),
          if (_pendingUnsafeConfirm != null)
            _buildUnsafeConfirmCard(context, _pendingUnsafeConfirm!),
          ConstrainedBox(
            constraints: const BoxConstraints(maxHeight: 320, minHeight: 100),
            child: _devices.isEmpty
                ? Center(
                    child: Padding(
                      padding: const EdgeInsets.symmetric(vertical: 28),
                      child: Text(
                        _stubSupported
                            ? 'No local USB devices found. Plug in a USB device and click Refresh.'
                            : 'No local USB devices available.',
                        style: Theme.of(context).textTheme.bodyMedium,
                        textAlign: TextAlign.center,
                      ),
                    ),
                  )
                : SingleChildScrollView(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: _devices
                          .map((d) => _buildDeviceRow(context, d))
                          .toList(),
                    ),
                  ),
          ),
        ],
      ),
    );
  }
}
