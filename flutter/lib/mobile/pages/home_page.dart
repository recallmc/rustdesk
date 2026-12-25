import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/mobile/pages/server_page.dart';
import 'package:flutter_hbb/mobile/pages/settings_page.dart';
import 'package:flutter_hbb/web/settings_page.dart';
import 'package:get/get.dart';
import '../../common.dart';
import '../../common/widgets/chat_page.dart';
import '../../models/platform_model.dart';
import '../../models/state_model.dart';
import 'connection_page.dart';

abstract class PageShape extends Widget {
  final String title = "";
  final Widget icon = Icon(null);
  final List<Widget> appBarActions = [];
}

class HomePage extends StatefulWidget {
  static final homeKey = GlobalKey<HomePageState>();

  HomePage() : super(key: homeKey);

  @override
  HomePageState createState() => HomePageState();
}

class HomePageState extends State<HomePage> {
  var _selectedIndex = 0;
  int get selectedIndex => _selectedIndex;
  final List<PageShape> _pages = [];
  int _chatPageTabIndex = -1;
  bool get isChatPageCurrentTab => isAndroid
      ? _selectedIndex == _chatPageTabIndex
      : false; // change this when ios have chat page

  void refreshPages() {
    setState(() {
      initPages();
    });
  }

  @override
  void initState() {
    super.initState();
    initPages();
  }

  void initPages() {
    _pages.clear();
    if (!bind.isIncomingOnly()) {
      _pages.add(ConnectionPage(
        appBarActions: [],
      ));
    }
    if (isAndroid && !bind.isOutgoingOnly()) {
      _chatPageTabIndex = _pages.length;
      _pages.addAll([ChatPage(type: ChatPageType.mobileMain), ServerPage()]);
    }
    _pages.add(SettingsPage());
  }

  /// Switches to [index], closing the chat overlays when the chat tab becomes current.
  ///
  /// Shared by the phone bottom bar, the landscape side rail and the "chat" shortcut in the
  /// incoming-connections list, so every entry point behaves the same in either orientation.
  void selectTab(int index) {
    if (!mounted || index < 0 || index >= _pages.length || index == _selectedIndex) {
      return;
    }
    setState(() {
      _selectedIndex = index;
      if (isChatPageCurrentTab) {
        gFFI.chatModel.hideChatIconOverlay();
        gFFI.chatModel.hideChatWindowOverlay();
        gFFI.chatModel
            .mobileClearClientUnread(gFFI.chatModel.currentKey.connId);
      }
    });
  }

  /// Forces the phone into landscape or back to portrait, regardless of the system auto-rotate
  /// setting. The layout follows MediaQuery, so the existing landscape UI takes over.
  Future<void> _toggleOrientation() async {
    if (!isMobile) return;
    final toLandscape = !isMobileLandscape(context);
    await SystemChrome.setPreferredOrientations(toLandscape
        ? const [DeviceOrientation.landscapeLeft, DeviceOrientation.landscapeRight]
        : const [DeviceOrientation.portraitUp]);
  }

  Widget _buildOrientationToggle(bool landscape) {
    return IconButton(
      tooltip: translate(landscape ? 'Switch to portrait' : 'Switch to landscape'),
      icon: Icon(landscape
          ? Icons.stay_current_portrait
          : Icons.stay_current_landscape),
      onPressed: _toggleOrientation,
    );
  }

  @override
  Widget build(BuildContext context) {
    final landscape = isMobileLandscape(context);
    final safePadding = MediaQuery.of(context).padding;
    final body = Expanded(
      key: const ValueKey('home-body-slot'),
      child: Padding(
        padding: EdgeInsets.only(right: landscape ? safePadding.right : 0),
        child: KeyedSubtree(
          key: const ValueKey('home-body'),
          child: _pages.elementAt(_selectedIndex),
        ),
      ),
    );
    return WillPopScope(
        onWillPop: () async {
          if (_selectedIndex != 0) {
            setState(() {
              _selectedIndex = 0;
            });
          } else {
            return true;
          }
          return false;
        },
        child: Scaffold(
          // backgroundColor: MyTheme.grayBg,
          appBar: AppBar(
            centerTitle: true,
            title: appTitle(),
            actions: [
              ..._pages.elementAt(_selectedIndex).appBarActions,
              if (isMobile) _buildOrientationToggle(landscape),
            ],
          ),
          // In landscape the vertical space is too precious for a bottom bar: the tabs move to
          // a narrow rail on the left, which also keeps the page itself at full height when the
          // keyboard is up. Portrait keeps the original bottom navigation untouched.
          bottomNavigationBar: landscape
              ? null
              : BottomNavigationBar(
                  key: navigationBarKey,
                  items: _pages
                      .map((page) => BottomNavigationBarItem(
                          icon: page.icon, label: page.title))
                      .toList(),
                  currentIndex: _selectedIndex,
                  type: BottomNavigationBarType.fixed,
                  selectedItemColor: MyTheme.accent, //
                  unselectedItemColor: MyTheme.darkGray,
                  onTap: selectTab,
                ),
          body: Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (landscape)
                _MobileLandscapeNav(
                  key: const ValueKey('home-landscape-nav'),
                  pages: _pages,
                  selectedIndex: _selectedIndex,
                  onTap: selectTab,
                ),
              body,
            ],
          ),
        ));
  }

  Widget appTitle() {
    final currentUser = gFFI.chatModel.currentUser;
    final currentKey = gFFI.chatModel.currentKey;
    if (isChatPageCurrentTab &&
        currentUser != null &&
        currentKey.peerId.isNotEmpty) {
      final connected =
          gFFI.serverModel.clients.any((e) => e.id == currentKey.connId);
      return Row(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          Tooltip(
            message: currentKey.isOut
                ? translate('Outgoing connection')
                : translate('Incoming connection'),
            child: Icon(
              currentKey.isOut
                  ? Icons.call_made_rounded
                  : Icons.call_received_rounded,
            ),
          ),
          Expanded(
            child: Center(
              child: Row(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  Text(
                    "${currentUser.firstName}   ${currentUser.id}",
                  ),
                  if (connected)
                    Container(
                      width: 10,
                      height: 10,
                      decoration: BoxDecoration(
                          shape: BoxShape.circle,
                          color: Color.fromARGB(255, 133, 246, 199)),
                    ).marginSymmetric(horizontal: 2),
                ],
              ),
            ),
          ),
        ],
      );
    }
    return Text(bind.mainGetAppNameSync());
  }
}

/// Narrow vertical tab bar used on phones in landscape.
///
/// Scrolls instead of overflowing when the window is shorter than the number of tabs; each item
/// keeps a 56 px row so it stays an easy tap target.
class _MobileLandscapeNav extends StatelessWidget {
  const _MobileLandscapeNav({
    Key? key,
    required this.pages,
    required this.selectedIndex,
    required this.onTap,
  }) : super(key: key);

  final List<PageShape> pages;
  final int selectedIndex;
  final ValueChanged<int> onTap;

  @override
  Widget build(BuildContext context) {
    final background = Theme.of(context).bottomNavigationBarTheme.backgroundColor ??
        Theme.of(context).canvasColor;
    final leftInset = MediaQuery.of(context).padding.left;
    return Container(
      width: 76 + leftInset,
      color: background,
      padding: EdgeInsets.only(left: leftInset),
      child: SingleChildScrollView(
        padding: const EdgeInsets.symmetric(vertical: 6),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            for (var i = 0; i < pages.length; i++) _buildItem(context, i)
          ],
        ),
      ),
    );
  }

  Widget _buildItem(BuildContext context, int index) {
    final page = pages[index];
    final selected = index == selectedIndex;
    final color = selected ? MyTheme.accent : MyTheme.darkGray;
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
      child: Semantics(
        button: true,
        selected: selected,
        label: page.title,
        child: Material(
          color: selected
              ? MyTheme.accent.withOpacity(0.12)
              : Colors.transparent,
          borderRadius: BorderRadius.circular(10),
          child: InkWell(
            borderRadius: BorderRadius.circular(10),
            onTap: () => onTap(index),
            child: SizedBox(
              height: 56,
              width: double.infinity,
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  IconTheme(
                    data: IconThemeData(color: color, size: 22),
                    child: page.icon,
                  ),
                  const SizedBox(height: 2),
                  Text(
                    page.title,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    textAlign: TextAlign.center,
                    style: TextStyle(
                      color: color,
                      fontSize: 10.5,
                      height: 1.1,
                      fontWeight:
                          selected ? FontWeight.w600 : FontWeight.normal,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class WebHomePage extends StatelessWidget {
  final connectionPage =
      ConnectionPage(appBarActions: <Widget>[const WebSettingsPage()]);

  @override
  Widget build(BuildContext context) {
    stateGlobal.isInMainPage = true;
    handleUnilink(context);
    return Scaffold(
      // backgroundColor: MyTheme.grayBg,
      appBar: AppBar(
        centerTitle: true,
        title: Text("${bind.mainGetAppNameSync()} (Preview)"),
        actions: connectionPage.appBarActions,
      ),
      body: connectionPage,
    );
  }

  handleUnilink(BuildContext context) {
    if (webInitialLink.isEmpty) {
      return;
    }
    final link = webInitialLink;
    webInitialLink = '';
    final splitter = ["/#/", "/#", "#/", "#"];
    var fakelink = '';
    for (var s in splitter) {
      if (link.contains(s)) {
        var list = link.split(s);
        if (list.length < 2 || list[1].isEmpty) {
          return;
        }
        list.removeAt(0);
        fakelink = "rustdesk://${list.join(s)}";
        break;
      }
    }
    if (fakelink.isEmpty) {
      return;
    }
    final uri = Uri.tryParse(fakelink);
    if (uri == null) {
      return;
    }
    final args = urlLinkToCmdArgs(uri);
    if (args == null || args.isEmpty) {
      return;
    }
    bool isFileTransfer = false;
    bool isViewCamera = false;
    bool isTerminal = false;
    String? id;
    String? password;
    var loginMethod = '';
    for (int i = 0; i < args.length; i++) {
      switch (args[i]) {
        case '--connect':
        case '--play':
          id = args[i + 1];
          i++;
          break;
        case '--file-transfer':
          isFileTransfer = true;
          id = args[i + 1];
          i++;
          break;
        case '--view-camera':
          isViewCamera = true;
          id = args[i + 1];
          i++;
          break;
        case '--terminal':
          isTerminal = true;
          id = args[i + 1];
          i++;
          break;
        case '--terminal-admin':
          setEnvTerminalAdmin();
          isTerminal = true;
          id = args[i + 1];
          i++;
          break;
        case '--password':
          password = args[i + 1];
          i++;
          break;
        case '--request-approval':
          loginMethod = 'request-approval';
          break;
        default:
          break;
      }
    }
    if (id != null) {
      connect(context, id, 
        isFileTransfer: isFileTransfer, 
        isViewCamera: isViewCamera, 
        isTerminal: isTerminal,
        loginMethod: loginMethod,
        password: password);
    }
  }
}
