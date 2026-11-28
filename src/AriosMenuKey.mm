#import <UIKit/UIKit.h>
#import <Security/Security.h>
#include <mach-o/dyld.h>

static NSString *ARDecodedEndpoint(void) {
    // "https://arios-vip.com/api/check_key.php"
    const uint8_t enc[] = {
        'h'^0x5A, 't'^0x5A, 't'^0x5A, 'p'^0x5A, 's'^0x5A, ':'^0x5A, '/'^0x5A, '/'^0x5A,
        'a'^0x5A, 'r'^0x5A, 'i'^0x5A, 'o'^0x5A, 's'^0x5A, '-'^0x5A, 'v'^0x5A, 'i'^0x5A, 'p'^0x5A, '.'^0x5A,
        'c'^0x5A, 'o'^0x5A, 'm'^0x5A, '/'^0x5A, 'a'^0x5A, 'p'^0x5A, 'i'^0x5A, '/'^0x5A,
        'c'^0x5A, 'h'^0x5A, 'e'^0x5A, 'c'^0x5A, 'k'^0x5A, '_'^0x5A, 'k'^0x5A, 'e'^0x5A, 'y'^0x5A, '.'^0x5A,
        'p'^0x5A, 'h'^0x5A, 'p'^0x5A
    };
    size_t len = sizeof(enc);
    NSMutableString *out = [NSMutableString stringWithCapacity:len];
    for (size_t i = 0; i < len; i++) {
        [out appendFormat:@"%c", (char)(enc[i] ^ 0x5A)];
    }
    return out;
}

static NSString *ARDecodedIconURL(void) {
    // "https://arios-vip.com/images/ar.png"
    const uint8_t enc[] = {
        'h'^0x5A, 't'^0x5A, 't'^0x5A, 'p'^0x5A, 's'^0x5A, ':'^0x5A, '/'^0x5A, '/'^0x5A,
        'a'^0x5A, 'r'^0x5A, 'i'^0x5A, 'o'^0x5A, 's'^0x5A, '-'^0x5A, 'v'^0x5A, 'i'^0x5A, 'p'^0x5A, '.'^0x5A,
        'c'^0x5A, 'o'^0x5A, 'm'^0x5A, '/'^0x5A, 'i'^0x5A, 'm'^0x5A, 'a'^0x5A, 'g'^0x5A, 'e'^0x5A, 's'^0x5A, '/'^0x5A,
        'a'^0x5A, 'r'^0x5A, '.'^0x5A, 'p'^0x5A, 'n'^0x5A, 'g'^0x5A
    };
    size_t len = sizeof(enc);
    NSMutableString *out = [NSMutableString stringWithCapacity:len];
    for (size_t i = 0; i < len; i++) {
        [out appendFormat:@"%c", (char)(enc[i] ^ 0x5A)];
    }
    return out;
}

static BOOL ARIsTurkishLocale(void) {
    NSString *lang = [[NSLocale preferredLanguages] firstObject] ?: @"en";
    return [lang.lowercaseString hasPrefix:@"tr"];
}

static NSString *ARLoc(NSString *en, NSString *tr) {
    return ARIsTurkishLocale() ? tr : en;
}

static NSString *ARDeviceId(void) {
    NSString *service = @"com.ariosvip.deviceid";
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: @"device_uuid",
        (__bridge id)kSecReturnData: @YES
    };
    CFTypeRef result = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) == errSecSuccess && result) {
        NSData *data = (__bridge_transfer NSData *)result;
        NSString *existing = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (existing.length > 0) return existing;
    }
    NSString *created = [[NSUUID UUID] UUIDString];
    NSData *newData = [created dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *addQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: @"device_uuid",
        (__bridge id)kSecValueData: newData
    };
    SecItemAdd((__bridge CFDictionaryRef)addQuery, NULL);
    return created;
}

@interface ARFloatingBadgeView : UIView
@property (nonatomic, strong) UIImageView *iconView;
@property (nonatomic, copy) void (^onTapAction)(void);
@end

@implementation ARFloatingBadgeView

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.layer.cornerRadius = frame.size.width / 2.0;
        self.layer.masksToBounds = YES;
        self.layer.borderWidth = 1.5;
        self.layer.borderColor = [UIColor colorWithRed:1.0 green:0.42 blue:0.1 alpha:0.95].CGColor;
        self.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.75];

        _iconView = [[UIImageView alloc] initWithFrame:self.bounds];
        _iconView.contentMode = UIViewContentModeScaleAspectFill;
        _iconView.clipsToBounds = YES;
        [self addSubview:_iconView];

        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
        [self addGestureRecognizer:pan];

        UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(handleTap:)];
        [self addGestureRecognizer:tap];

        [self loadRemoteIcon];
    }
    return self;
}

- (void)loadRemoteIcon {
    NSURL *url = [NSURL URLWithString:ARDecodedIconURL()];
    if (!url) return;
    [[[NSURLSession sharedSession] dataTaskWithURL:url completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        if (!data || err) return;
        UIImage *img = [UIImage imageWithData:data];
        if (!img) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            self.iconView.image = img;
        });
    }] resume];
}

- (void)handlePan:(UIPanGestureRecognizer *)pan {
    UIView *parent = self.superview;
    if (!parent) return;
    CGPoint translation = [pan translationInView:parent];
    CGPoint center = self.center;
    center.x += translation.x;
    center.y += translation.y;

    CGFloat halfW = self.bounds.size.width / 2.0 + 8.0;
    CGFloat halfH = self.bounds.size.height / 2.0 + 8.0;
    CGSize sz = parent.bounds.size;
    center.x = MIN(MAX(center.x, halfW), sz.width - halfW);
    center.y = MIN(MAX(center.y, halfH), sz.height - halfH);

    self.center = center;
    [pan setTranslation:CGPointZero inView:parent];
}

- (void)handleTap:(UITapGestureRecognizer *)tap {
    if (self.onTapAction) {
        self.onTapAction();
    }
}

@end

@interface AriosKeyController : NSObject
@property (nonatomic, strong) UIWindow *overlayWindow;
@property (nonatomic, strong) UIView *authCard;
@property (nonatomic, strong) UITextField *keyField;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) ARFloatingBadgeView *floatingButton;
@property (nonatomic, strong) UILabel *expiryBanner;
@property (nonatomic, strong) NSTimer *expiryTimer;
@property (nonatomic, strong) NSDate *expiryDate;
@end

@implementation AriosKeyController

+ (instancetype)shared {
    static AriosKeyController *inst;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[AriosKeyController alloc] init];
    });
    return inst;
}

- (UIWindow *)keyOverlayWindow {
    if (_overlayWindow) return _overlayWindow;
    UIWindow *win = nil;
    if (@available(iOS 13.0, *)) {
        for (UIWindowScene *scene in [UIApplication sharedApplication].connectedScenes) {
            if (scene.activationState == UISceneActivationStateForegroundActive) {
                win = [[UIWindow alloc] initWithWindowScene:scene];
                break;
            }
        }
    }
    if (!win) {
        win = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    }
    win.windowLevel = UIWindowLevelAlert + 100;
    win.backgroundColor = [UIColor clearColor];
    win.rootViewController = [UIViewController new];
    win.hidden = NO;
    _overlayWindow = win;
    return _overlayWindow;
}

- (void)scheduleAuthPromptAfterDelay {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [self presentNonDismissibleAuthModal];
    });
}

- (void)presentNonDismissibleAuthModal {
    UIWindow *win = [self keyOverlayWindow];
    if (_authCard) return;

    CGRect bounds = win.bounds;
    CGFloat cardWidth = MIN(340.0, bounds.size.width - 48.0);
    CGFloat cardHeight = 250.0;

    UIView *card = [[UIView alloc] initWithFrame:CGRectMake((bounds.size.width - cardWidth) / 2.0,
                                                          (bounds.size.height - cardHeight) / 2.0,
                                                          cardWidth,
                                                          cardHeight)];
    card.backgroundColor = [UIColor colorWithRed:0.09 green:0.09 blue:0.12 alpha:0.96];
    card.layer.cornerRadius = 16.0;
    card.layer.borderWidth = 1.0;
    card.layer.borderColor = [UIColor colorWithRed:1.0 green:0.45 blue:0.15 alpha:0.7].CGColor;
    card.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin |
                           UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleBottomMargin;

    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(16, 14, cardWidth - 32, 24)];
    title.text = @"ARIOS VIP";
    title.textColor = [UIColor whiteColor];
    title.font = [UIFont boldSystemFontOfSize:17];
    title.textAlignment = NSTextAlignmentCenter;
    [card addSubview:title];

    UIButton *supportBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    supportBtn.frame = CGRectMake(16, 42, cardWidth - 32, 24);
    NSString *supportPrefix = ARLoc(@"Help / Support: ", @"Destek / Yardım: ");
    [supportBtn setTitle:[NSString stringWithFormat:@"✈️ %@@aremreee", supportPrefix] forState:UIControlStateNormal];
    [supportBtn setTitleColor:[UIColor colorWithRed:0.35 green:0.72 blue:1.0 alpha:1.0] forState:UIControlStateNormal];
    supportBtn.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightSemibold];
    [supportBtn addTarget:self action:@selector(openTelegramSupport) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:supportBtn];

    UITextField *tf = [[UITextField alloc] initWithFrame:CGRectMake(16, 76, cardWidth - 32, 40)];
    tf.placeholder = ARLoc(@"Paste license key...", @"Lisans key yapıştır...");
    tf.textColor = [UIColor whiteColor];
    tf.backgroundColor = [UIColor colorWithRed:0.16 green:0.16 blue:0.20 alpha:1.0];
    tf.layer.cornerRadius = 10.0;
    tf.font = [UIFont systemFontOfSize:14];
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.autocapitalizationType = UITextAutocapitalizationTypeNone;

    UIButton *pasteBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    pasteBtn.frame = CGRectMake(0, 0, 68, 36);
    [pasteBtn setTitle:ARLoc(@"📋 Paste", @"📋 Yapıştır") forState:UIControlStateNormal];
    [pasteBtn setTitleColor:[UIColor colorWithRed:1.0 green:0.55 blue:0.15 alpha:1.0] forState:UIControlStateNormal];
    pasteBtn.titleLabel.font = [UIFont systemFontOfSize:12 weight:UIFontWeightBold];
    [pasteBtn addTarget:self action:@selector(pasteKeyFromClipboard) forControlEvents:UIControlEventTouchUpInside];
    tf.rightView = pasteBtn;
    tf.rightViewMode = UITextFieldViewModeAlways;

    UIView *leftPad = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 10, 40)];
    tf.leftView = leftPad;
    tf.leftViewMode = UITextFieldViewModeAlways;

    [card addSubview:tf];
    _keyField = tf;

    UIButton *loginBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    loginBtn.frame = CGRectMake(16, 128, cardWidth - 32, 42);
    loginBtn.backgroundColor = [UIColor colorWithRed:0.95 green:0.35 blue:0.1 alpha:1.0];
    loginBtn.layer.cornerRadius = 10.0;
    [loginBtn setTitle:ARLoc(@"Login", @"Giriş") forState:UIControlStateNormal];
    [loginBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    loginBtn.titleLabel.font = [UIFont boldSystemFontOfSize:15];
    [loginBtn addTarget:self action:@selector(submitKeyVerification) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:loginBtn];

    UILabel *status = [[UILabel alloc] initWithFrame:CGRectMake(16, 178, cardWidth - 32, 56)];
    status.numberOfLines = 2;
    status.textAlignment = NSTextAlignmentCenter;
    status.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    status.textColor = [UIColor lightGrayColor];
    [card addSubview:status];
    _statusLabel = status;

    [win.rootViewController.view addSubview:card];
    _authCard = card;
}

- (void)openTelegramSupport {
    NSURL *tgApp = [NSURL URLWithString:@"tg://resolve?domain=aremreee"];
    NSURL *tgWeb = [NSURL URLWithString:@"https://t.me/aremreee"];
    if ([[UIApplication sharedApplication] canOpenURL:tgApp]) {
        [[UIApplication sharedApplication] openURL:tgApp options:@{} completionHandler:nil];
    } else {
        [[UIApplication sharedApplication] openURL:tgWeb options:@{} completionHandler:nil];
    }
}

- (void)pasteKeyFromClipboard {
    NSString *clip = [UIPasteboard generalPasteboard].string ?: @"";
    _keyField.text = [clip stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

- (void)submitKeyVerification {
    NSString *key = [_keyField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (key.length == 0) {
        _statusLabel.textColor = [UIColor systemRedColor];
        _statusLabel.text = ARLoc(@"Invalid key", @"Key yanlış");
        return;
    }

    _statusLabel.textColor = [UIColor lightGrayColor];
    _statusLabel.text = ARLoc(@"Checking key...", @"Key kontrol ediliyor...");

    NSURL *url = [NSURL URLWithString:ARDecodedEndpoint()];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];

    NSDictionary *payload = @{
        @"key": key,
        @"device_id": ARDeviceId(),
        @"platform": @"iOS"
    };
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];

    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (err || !data) {
                self->_statusLabel.textColor = [UIColor systemRedColor];
                self->_statusLabel.text = ARLoc(@"Invalid key", @"Key yanlış");
                return;
            }
            NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            NSString *status = [json[@"status"] isKindOfClass:[NSString class]] ? json[@"status"] : @"invalid";

            if ([status isEqualToString:@"valid"] || [status isEqualToString:@"ok"] || [status isEqualToString:@"active"]) {
                NSTimeInterval expTs = [json[@"expires_at"] doubleValue];
                self->_expiryDate = expTs > 0 ? [NSDate dateWithTimeIntervalSince1970:expTs] : [[NSDate date] dateByAddingTimeInterval:3600];
                self->_statusLabel.textColor = [UIColor systemGreenColor];
                self->_statusLabel.text = ARLoc(@"Welcome", @"Hoşgeldiniz");

                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    [self->_authCard removeFromSuperview];
                    self->_authCard = nil;
                    [self showFloatingBadgeAndExpiry];
                    [self startExpiryMonitor];
                });
            } else if ([status isEqualToString:@"expired"]) {
                self->_statusLabel.textColor = [UIColor systemOrangeColor];
                self->_statusLabel.text = ARLoc(@"Key expired", @"Key Süresi Dolmuş");
            } else if ([status isEqualToString:@"inactive"] || [status isEqualToString:@"disabled"] || [status isEqualToString:@"deleted"] || [status isEqualToString:@"revoked"]) {
                self->_statusLabel.textColor = [UIColor systemRedColor];
                self->_statusLabel.text = ARLoc(@"Key Not Active", @"Key Aktif Değil");
            } else {
                self->_statusLabel.textColor = [UIColor systemRedColor];
                self->_statusLabel.text = ARLoc(@"Invalid key", @"Key yanlış");
            }
        });
    }] resume];
}

- (void)showFloatingBadgeAndExpiry {
    UIWindow *win = [self keyOverlayWindow];
    CGRect bounds = win.bounds;

    if (!_floatingButton) {
        CGFloat size = 54.0;
        ARFloatingBadgeView *badge = [[ARFloatingBadgeView alloc] initWithFrame:CGRectMake(bounds.size.width - size - 24.0,
                                                                                         bounds.size.height / 2.0 - size / 2.0,
                                                                                         size,
                                                                                         size)];
        __weak typeof(self) weakSelf = self;
        badge.onTapAction = ^{
            [weakSelf handleFloatingBadgeTap];
        };
        [win.rootViewController.view addSubview:badge];
        _floatingButton = badge;
    }

    if (!_expiryBanner) {
        UILabel *banner = [[UILabel alloc] initWithFrame:CGRectMake(14.0, bounds.size.height - 34.0, 290.0, 22.0)];
        banner.font = [UIFont boldSystemFontOfSize:11.0];
        banner.textColor = [UIColor whiteColor];
        banner.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.55];
        banner.layer.cornerRadius = 6.0;
        banner.layer.masksToBounds = YES;
        banner.autoresizingMask = UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleRightMargin;
        [win.rootViewController.view addSubview:banner];
        _expiryBanner = banner;
    }

    [self updateExpiryLabel];
}

- (void)updateExpiryLabel {
    NSDateFormatter *fmt = [[NSDateFormatter alloc] init];
    fmt.dateFormat = @"yyyy-MM-dd HH:mm";
    NSString *dateStr = _expiryDate ? [fmt stringFromDate:_expiryDate] : @"-";
    _expiryBanner.text = [NSString stringWithFormat:@"  ARIOS Key Expiry: %@  ", dateStr];
}

- (void)startExpiryMonitor {
    [_expiryTimer invalidate];
    _expiryTimer = [NSTimer scheduledTimerWithTimeInterval:5.0
                                                   target:self
                                                 selector:@selector(checkExpiryTick)
                                                 userInfo:nil
                                                  repeats:YES];
}

- (void)checkExpiryTick {
    if (!_expiryDate || [[NSDate date] compare:_expiryDate] != NSOrderedAscending) {
        [_expiryTimer invalidate];
        [_floatingButton removeFromSuperview];
        _floatingButton = nil;
        exit(0);
    }
}

- (void)handleFloatingBadgeTap {
    [self presentResetGuestToast];
    [self triggerDoubleThreeFingerTap];
}

- (void)presentResetGuestToast {
    UIWindow *win = [self keyOverlayWindow];
    CGFloat w = 180.0;
    CGFloat h = 34.0;
    CGPoint topCenter = CGPointMake(win.bounds.size.width / 2.0, 44.0);
    UILabel *toast = [[UILabel alloc] initWithFrame:CGRectMake(topCenter.x - w / 2.0, topCenter.y - h / 2.0, w, h)];
    toast.text = @"Reset Guest";
    toast.textAlignment = NSTextAlignmentCenter;
    toast.textColor = [UIColor whiteColor];
    toast.font = [UIFont boldSystemFontOfSize:13.0];
    toast.layer.cornerRadius = 10.0;
    toast.layer.masksToBounds = YES;

    CAGradientLayer *grad = [CAGradientLayer layer];
    grad.frame = toast.bounds;
    grad.colors = @[
        (id)[UIColor colorWithRed:0.92 green:0.18 blue:0.12 alpha:0.95].CGColor,
        (id)[UIColor colorWithRed:1.0 green:0.48 blue:0.08 alpha:0.95].CGColor
    ];
    grad.startPoint = CGPointMake(0, 0.5);
    grad.endPoint = CGPointMake(1, 0.5);
    [toast.layer insertSublayer:grad atIndex:0];

    [win.rootViewController.view addSubview:toast];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [toast removeFromSuperview];
    });
}

- (void)triggerDoubleThreeFingerTap {
    [[NSNotificationCenter defaultCenter] postNotificationName:@"AriosDoubleThreeFingerTapNotification" object:nil];
}

@end

__attribute__((constructor))
static void AriosDylibInit(void) {
    [[AriosKeyController shared] scheduleAuthPromptAfterDelay];
}
