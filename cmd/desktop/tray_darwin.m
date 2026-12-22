#import <Cocoa/Cocoa.h>
#include "tray_darwin.h"

// Exported Go callbacks declared in tray_darwin.go.
extern void goTrayOnShow(void);
extern void goTrayOnDisconnectAll(void);
extern void goTrayOnQuit(void);

static const int kTrayStateDisconnected = 0;
static const int kTrayStateConnecting = 1;
static const int kTrayStateConnected = 2;

static const CGFloat kAlphaDimmed = 0.45;
static const CGFloat kAlphaPulseLow = 0.45;
static const CGFloat kAlphaFull = 1.0;

@interface GTTrayDelegate : NSObject
@property(nonatomic, strong) NSStatusItem *statusItem;
@property(nonatomic, strong) NSMenuItem *statusMenuItem;
@property(nonatomic, strong) NSMenuItem *disconnectMenuItem;
@property(nonatomic, strong) NSTimer *pulseTimer;
@property(nonatomic, assign) BOOL pulseHigh;
@property(nonatomic, assign) int currentState;
@end

@implementation GTTrayDelegate

- (void)stopPulse {
    if (self.pulseTimer != nil) {
        [self.pulseTimer invalidate];
        self.pulseTimer = nil;
    }
}

- (void)startPulse {
    if (self.pulseTimer != nil) {
        return;
    }
    self.pulseHigh = YES;
    if (self.statusItem.button != nil) {
        self.statusItem.button.alphaValue = kAlphaFull;
    }
    self.pulseTimer = [NSTimer scheduledTimerWithTimeInterval:0.45
                                                       target:self
                                                     selector:@selector(onPulseTick:)
                                                     userInfo:nil
                                                      repeats:YES];
}

- (void)onPulseTick:(NSTimer *)timer {
    (void)timer;
    if (self.currentState != kTrayStateConnecting || self.statusItem.button == nil) {
        [self stopPulse];
        return;
    }
    self.pulseHigh = !self.pulseHigh;
    self.statusItem.button.alphaValue = self.pulseHigh ? kAlphaFull : kAlphaPulseLow;
}

- (void)applyState:(int)stateCode status:(NSString *)statusText canDisconnect:(BOOL)canDisconnect {
    self.currentState = stateCode;
    if (self.statusMenuItem != nil && statusText != nil) {
        self.statusMenuItem.title = statusText;
    }
    if (self.disconnectMenuItem != nil) {
        self.disconnectMenuItem.enabled = canDisconnect;
    }
    NSStatusBarButton *button = self.statusItem.button;
    if (button == nil) {
        return;
    }
    if (statusText != nil) {
        button.toolTip = statusText;
    }
    if (stateCode == kTrayStateConnecting) {
        [self startPulse];
        return;
    }
    [self stopPulse];
    button.alphaValue = (stateCode == kTrayStateConnected) ? kAlphaFull : kAlphaDimmed;
}

- (void)onShowClicked:(id)sender {
    (void)sender;
    goTrayOnShow();
}

- (void)onDisconnectClicked:(id)sender {
    (void)sender;
    goTrayOnDisconnectAll();
}

- (void)onQuitClicked:(id)sender {
    (void)sender;
    goTrayOnQuit();
}

@end

static GTTrayDelegate *gTrayDelegate = nil;

void gtTrayInit(const void *iconBytes, size_t iconLen) {
    NSData *iconData = nil;
    if (iconBytes != NULL && iconLen > 0) {
        iconData = [NSData dataWithBytes:iconBytes length:iconLen];
    }

    dispatch_async(dispatch_get_main_queue(), ^{
        if (gTrayDelegate != nil) {
            return;
        }

        GTTrayDelegate *delegate = [[GTTrayDelegate alloc] init];
        NSStatusItem *item = [[NSStatusBar systemStatusBar] statusItemWithLength:NSSquareStatusItemLength];
        NSStatusBarButton *button = item.button;
        if (button != nil && iconData != nil) {
            NSImage *image = [[NSImage alloc] initWithData:iconData];
            if (image != nil) {
                [image setSize:NSMakeSize(18.0, 18.0)];
                // Template mode lets macOS auto-tint dark black on light menu bars and white on dark menu bars.
                [image setTemplate:YES];
                button.image = image;
            }
        }
        if (button != nil) {
            button.alphaValue = kAlphaDimmed;
            button.toolTip = @"GoTunnel — Disconnected";
        }

        NSMenu *menu = [[NSMenu alloc] initWithTitle:@"GoTunnel"];
        [menu setAutoenablesItems:NO];

        NSMenuItem *statusItem = [[NSMenuItem alloc] initWithTitle:@"GoTunnel — Disconnected"
                                                            action:nil
                                                     keyEquivalent:@""];
        statusItem.enabled = NO;
        [menu addItem:statusItem];
        [menu addItem:[NSMenuItem separatorItem]];

        NSMenuItem *showItem = [[NSMenuItem alloc] initWithTitle:@"Show GoTunnel"
                                                          action:@selector(onShowClicked:)
                                                   keyEquivalent:@""];
        showItem.target = delegate;
        [menu addItem:showItem];

        NSMenuItem *disconnectItem = [[NSMenuItem alloc] initWithTitle:@"Disconnect All"
                                                                action:@selector(onDisconnectClicked:)
                                                         keyEquivalent:@""];
        disconnectItem.target = delegate;
        disconnectItem.enabled = NO;
        [menu addItem:disconnectItem];

        [menu addItem:[NSMenuItem separatorItem]];

        NSMenuItem *quitItem = [[NSMenuItem alloc] initWithTitle:@"Quit GoTunnel"
                                                          action:@selector(onQuitClicked:)
                                                   keyEquivalent:@"q"];
        quitItem.target = delegate;
        [menu addItem:quitItem];

        item.menu = menu;

        delegate.statusItem = item;
        delegate.statusMenuItem = statusItem;
        delegate.disconnectMenuItem = disconnectItem;
        delegate.currentState = kTrayStateDisconnected;
        gTrayDelegate = delegate;
    });
}

void gtTrayUpdate(int stateCode, const char *statusText, int canDisconnect) {
    NSString *text = statusText != NULL ? [NSString stringWithUTF8String:statusText] : nil;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gTrayDelegate == nil) {
            return;
        }
        [gTrayDelegate applyState:stateCode status:text canDisconnect:(canDisconnect != 0)];
    });
}

void gtTrayActivateApp(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSApp activateIgnoringOtherApps:YES];
    });
}

void gtTrayClose(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gTrayDelegate == nil) {
            return;
        }
        [gTrayDelegate stopPulse];
        if (gTrayDelegate.statusItem != nil) {
            [[NSStatusBar systemStatusBar] removeStatusItem:gTrayDelegate.statusItem];
            gTrayDelegate.statusItem = nil;
        }
        gTrayDelegate = nil;
    });
}
