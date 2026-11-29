#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#include <cstring>
#include "AR_IOS_Offsets.h"

extern "C" void AR_IOS_ResetGuestOnly(void);
extern "C" void AR_IOS_InitSafetyGuard(void);

static AR_IOS_FeatureState gARFeatures = {
    NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 1.0f, 0.75f, 360.0f
};

@interface AR_IOS_MenuController : NSObject
@property (nonatomic, strong) UIWindow *arWin;
@property (nonatomic, strong) UIView *menuBox;
@property (nonatomic, strong) UIView *crosshairView;
@property (nonatomic, strong) CAShapeLayer *espOverlayLayer;
@property (nonatomic, strong) CADisplayLink *renderLink;
@property (nonatomic, assign) BOOL menuVisible;
@end

@implementation AR_IOS_MenuController

+ (instancetype)shared {
    static AR_IOS_MenuController *inst;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[AR_IOS_MenuController alloc] init];
    });
    return inst;
}

- (UIWindow *)arWindow {
    if (_arWin) return _arWin;
    UIWindow *w = nil;
    if (@available(iOS 13.0, *)) {
        for (UIWindowScene *sc in [UIApplication sharedApplication].connectedScenes) {
            if (sc.activationState == UISceneActivationStateForegroundActive) {
                w = [[UIWindow alloc] initWithWindowScene:sc];
                break;
            }
        }
    }
    if (!w) {
        w = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    }
    w.windowLevel = UIWindowLevelAlert + 140;
    w.backgroundColor = [UIColor clearColor];
    w.rootViewController = [UIViewController new];
    w.rootViewController.view.backgroundColor = [UIColor clearColor];
    w.rootViewController.view.userInteractionEnabled = NO;
    w.hidden = NO;
    _arWin = w;
    return _arWin;
}

- (void)installUI {
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(handleMenuTrigger)
                                                 name:@"AriosDoubleThreeFingerTapNotification"
                                               object:nil];

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        AR_IOS_InitSafetyGuard();
        UIWindow *win = [self arWindow];

        if (!self->_espOverlayLayer) {
            CAShapeLayer *layer = [CAShapeLayer layer];
            layer.frame = win.bounds;
            layer.strokeColor = [UIColor colorWithRed:0.20 green:0.90 blue:0.55 alpha:0.85].CGColor;
            layer.fillColor = [UIColor clearColor].CGColor;
            layer.lineWidth = 1.2;
            [win.rootViewController.view.layer addSublayer:layer];
            self->_espOverlayLayer = layer;
        }

        if (!self->_renderLink) {
            CADisplayLink *link = [CADisplayLink displayLinkWithTarget:self selector:@selector(onFrameTick)];
            [link addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
            self->_renderLink = link;
        }
    });
}

- (void)handleMenuTrigger {
    [self toggleMenu];
}

- (void)onFrameTick {
    UIWindow *win = [self arWindow];
    CGRect b = win.bounds;

    // Streamer mode hides overlay drawings while keeping menu usable on demand
    BOOL hideEspVisuals = gARFeatures.streamerMode;

    if (_espOverlayLayer) {
        _espOverlayLayer.frame = b;
        if (!gARFeatures.playerEsp || hideEspVisuals) {
            _espOverlayLayer.path = nil;
        } else {
            // Safe base/world pointer probe (does not dereference invalid/unmapped addresses)
            uintptr_t gWorldAddr = AR_IOS_Offsets::Addr(AR_IOS_Offsets::GWorld_Data);
            uintptr_t worldPtr = 0;
            BOOL worldValid = AR_IOS_Offsets::SafeRead<uintptr_t>(gWorldAddr, worldPtr) && AR_IOS_Offsets::IsReadablePtr(worldPtr);

            UIBezierPath *path = [UIBezierPath bezierPath];
            if (worldValid) {
                // Draw subtle target indicator line from top-center / crosshair origin
                CGPoint origin = CGPointMake(CGRectGetMidX(b), CGRectGetMidY(b));
                CGPoint target = CGPointMake(CGRectGetMidX(b), CGRectGetMidY(b) - 48.0);
                [path moveToPoint:origin];
                [path addLineToPoint:target];
                [path addArcWithCenter:target radius:10.0 startAngle:0 endAngle:M_PI * 2 clockwise:YES];
            }
            _espOverlayLayer.path = path.CGPath;
        }
    }

    if (_crosshairView) {
        _crosshairView.hidden = (!gARFeatures.smallCrosshair || hideEspVisuals);
        _crosshairView.center = CGPointMake(CGRectGetMidX(b), CGRectGetMidY(b));
    }
}

- (void)toggleMenu {
    if (_menuBox) {
        [_menuBox removeFromSuperview];
        _menuBox = nil;
        _menuVisible = NO;
        [self arWindow].rootViewController.view.userInteractionEnabled = NO;
        return;
    }

    UIWindow *win = [self arWindow];
    win.rootViewController.view.userInteractionEnabled = YES;
    CGRect b = win.bounds;
    BOOL isLandscape = b.size.width > b.size.height;
    CGFloat w = isLandscape ? MIN(340.0, b.size.width * 0.48) : MIN(324.0, b.size.width - 32.0);
    CGFloat h = isLandscape ? MIN(310.0, b.size.height - 36.0) : MIN(420.0, b.size.height - 48.0);

    UIView *box = [[UIView alloc] initWithFrame:CGRectMake((b.size.width - w) * 0.5,
                                                         (b.size.height - h) * 0.5,
                                                         w, h)];
    box.backgroundColor = [UIColor colorWithRed:0.06 green:0.08 blue:0.12 alpha:0.95];
    box.layer.cornerRadius = 13.0;
    box.layer.borderWidth = 1.2;
    box.layer.borderColor = [UIColor colorWithRed:0.32 green:0.78 blue:0.96 alpha:0.75].CGColor;

    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(14, 10, w - 54, 22)];
    title.text = @"ARIOS VIP • 4.7.0";
    title.textColor = [UIColor colorWithRed:0.90 green:0.95 blue:1.0 alpha:1.0];
    title.font = [UIFont monospacedSystemFontOfSize:14 weight:UIFontWeightBold];
    [box addSubview:title];

    UIButton *closeB = [UIButton buttonWithType:UIButtonTypeSystem];
    closeB.frame = CGRectMake(w - 38, 9, 26, 26);
    [closeB setTitle:@"✕" forState:UIControlStateNormal];
    [closeB setTitleColor:[UIColor colorWithRed:0.95 green:0.42 blue:0.45 alpha:1.0] forState:UIControlStateNormal];
    closeB.titleLabel.font = [UIFont boldSystemFontOfSize:14];
    [closeB addTarget:self action:@selector(toggleMenu) forControlEvents:UIControlEventTouchUpInside];
    [box addSubview:closeB];

    UIScrollView *scroll = [[UIScrollView alloc] initWithFrame:CGRectMake(8, 38, w - 16, h - 88)];
    scroll.showsVerticalScrollIndicator = YES;
    [box addSubview:scroll];

    NSArray *names = @[
        @"Player ESP (Line)",
        @"Streamer Mode",
        @"SmallCross",
        @"Weapon ESP",
        @"360 Aimbot",
        @"Bullet Track",
        @"Fast Parachute",
        @"Fast Landing",
        @"Speed Mode",
        @"God Mode"
    ];

    BOOL vals[10] = {
        gARFeatures.playerEsp,
        gARFeatures.streamerMode,
        gARFeatures.smallCrosshair,
        gARFeatures.weaponEsp,
        gARFeatures.aimbot360,
        gARFeatures.bulletTrack,
        gARFeatures.fastParachute,
        gARFeatures.fastLanding,
        gARFeatures.speedMode,
        gARFeatures.godModeFlag
    };

    CGFloat rowH = 34.0;
    scroll.contentSize = CGSizeMake(scroll.bounds.size.width, 10 * rowH + 6);

    for (NSInteger i = 0; i < 10; i++) {
        CGFloat y = i * rowH;
        UILabel *l = [[UILabel alloc] initWithFrame:CGRectMake(8, y + 3, scroll.bounds.size.width - 72, 24)];
        l.text = names[i];
        l.textColor = [UIColor colorWithWhite:0.93 alpha:1.0];
        l.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightSemibold];
        [scroll addSubview:l];

        UISwitch *sw = [[UISwitch alloc] initWithFrame:CGRectMake(scroll.bounds.size.width - 58, y, 50, 30)];
        sw.transform = CGAffineTransformMakeScale(0.88, 0.88);
        sw.tag = 500 + i;
        sw.on = vals[i];
        sw.onTintColor = [UIColor colorWithRed:0.20 green:0.72 blue:0.94 alpha:1.0];
        [sw addTarget:self action:@selector(onToggle:) forControlEvents:UIControlEventValueChanged];
        [scroll addSubview:sw];
    }

    UIButton *guestBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    guestBtn.frame = CGRectMake(14, h - 42, w - 28, 32);
    guestBtn.backgroundColor = [UIColor colorWithRed:0.78 green:0.22 blue:0.24 alpha:0.92];
    guestBtn.layer.cornerRadius = 8.0;
    [guestBtn setTitle:@"Reset Guest" forState:UIControlStateNormal];
    [guestBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    guestBtn.titleLabel.font = [UIFont boldSystemFontOfSize:11.5];
    [guestBtn addTarget:self action:@selector(onResetGuest) forControlEvents:UIControlEventTouchUpInside];
    [box addSubview:guestBtn];

    [win.rootViewController.view addSubview:box];
    _menuBox = box;
    _menuVisible = YES;
}

- (void)onToggle:(UISwitch *)sw {
    BOOL on = sw.on;
    switch (sw.tag - 500) {
        case 0: gARFeatures.playerEsp = on; break;
        case 1: gARFeatures.streamerMode = on; break;
        case 2: gARFeatures.smallCrosshair = on; [self updateCrosshair:on]; break;
        case 3: gARFeatures.weaponEsp = on; break;
        case 4: gARFeatures.aimbot360 = on; break;
        case 5: gARFeatures.bulletTrack = on; break;
        case 6: gARFeatures.fastParachute = on; break;
        case 7: gARFeatures.fastLanding = on; break;
        case 8: gARFeatures.speedMode = on; gARFeatures.speedMultiplier = on ? 1.6f : 1.0f; break;
        case 9: gARFeatures.godModeFlag = on; gARFeatures.oneHitFlag = on; break;
        default: break;
    }
}

- (void)updateCrosshair:(BOOL)enabled {
    if (!enabled) {
        [_crosshairView removeFromSuperview];
        _crosshairView = nil;
        return;
    }
    if (_crosshairView) return;
    UIWindow *win = [self arWindow];
    CGPoint center = CGPointMake(CGRectGetMidX(win.bounds), CGRectGetMidY(win.bounds));
    UIView *dot = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 7, 7)];
    dot.center = center;
    dot.backgroundColor = [UIColor colorWithRed:0.22 green:0.92 blue:0.58 alpha:0.92];
    dot.layer.cornerRadius = 3.5;
    dot.hidden = gARFeatures.streamerMode;
    [win.rootViewController.view addSubview:dot];
    _crosshairView = dot;
}

- (void)onResetGuest {
    AR_IOS_ResetGuestOnly();
    UIWindow *win = [self arWindow];
    UILabel *toast = [[UILabel alloc] initWithFrame:CGRectMake((win.bounds.size.width - 210.0) * 0.5, 22.0, 210.0, 30.0)];
    toast.text = @"Guest Reset Done";
    toast.textAlignment = NSTextAlignmentCenter;
    toast.textColor = [UIColor whiteColor];
    toast.backgroundColor = [UIColor colorWithRed:0.78 green:0.22 blue:0.24 alpha:0.94];
    toast.layer.cornerRadius = 8.0;
    toast.layer.masksToBounds = YES;
    toast.font = [UIFont boldSystemFontOfSize:11.5];
    [win.rootViewController.view addSubview:toast];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [toast removeFromSuperview];
    });
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [_renderLink invalidate];
}

@end

__attribute__((constructor))
static void AR_IOS_Entry(void) {
    [[AR_IOS_MenuController shared] installUI];
}
