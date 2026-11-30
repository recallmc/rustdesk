/// One-shot permission to send the saved OS password as soon as the session is up.
///
/// The flow it exists for: the user taps a peer, the phone's fingerprint authorises that tap, and
/// the remote is sitting at its logon screen. Sending the password then must happen on its own --
/// asking for a second fingerprint, or for the password to be typed by hand, is exactly the
/// "verified but nothing happened" state this replaces.
///
/// The permission is single use and belongs to one connection attempt: it is consumed when the
/// session becomes ready, and a tap that never connects leaves nothing behind.
class OsLoginAutoSend {
  OsLoginAutoSend._();

  static final OsLoginAutoSend instance = OsLoginAutoSend._();

  final Set<String> _authorized = {};

  /// Allows the next ready session for [peerId] to submit the saved OS password.
  void authorize(String peerId) => _authorized.add(peerId);

  /// Returns whether this peer was authorised, and clears the permission either way.
  bool consume(String peerId) => _authorized.remove(peerId);

  /// Drops every pending permission, e.g. when the peer list is rebuilt.
  void clear() => _authorized.clear();
}
