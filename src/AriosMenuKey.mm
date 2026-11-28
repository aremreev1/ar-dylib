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

static NSString *ARKeychainRead(NSString *account) {
    NSString *service = @"com.ariosvip.vault";
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecReturnData: @YES
    };
    CFTypeRef result = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) == errSecSuccess && result) {
        NSData *data = (__bridge_transfer NSData *)result;
        NSString *str = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (str.length > 0) return str;
    }
    return nil;
}

static void ARKeychainWrite(NSString *account, NSString *value) {
    NSString *service = @"com.ariosvip.vault";
    NSData *data = [value dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: account
    };
    SecItemDelete((__bridge CFDictionaryRef)query);
    NSDictionary *add = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecValueData: data
    };
    SecItemAdd((__bridge CFDictionaryRef)add, NULL);
}

static void ARKeychainClearSession(void) {
    NSString *service = @"com.ariosvip.vault";
    for (NSString *acc in @[@"saved_key", @"saved_exp_ts"]) {
        NSDictionary *query = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: service,
            (__bridge id)kSecAttrAccount: acc
        };
        SecItemDelete((__bridge CFDictionaryRef)query);
    }
}

static NSString *ARDeviceId(void) {
    NSString *existing = ARKeychainRead(@"device_uuid");
    if (existing.length > 0) return existing;
    NSString *created = [[NSUUID UUID] UUIDString];
    ARKeychainWrite(@"device_uuid", created);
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
        self.layer.borderColor = [UIColor colorWithRed:0.15 green:0.78 blue:1.0 alpha:0.95].CGColor;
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
@property (nonatomic, assign) BOOL promptScheduled;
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
    if (_promptScheduled) return;
    _promptScheduled = YES;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        NSString *savedKey = ARKeychainRead(@"saved_key");
        NSString *savedExp = ARKeychainRead(@"saved_exp_ts");
        NSTimeInterval expTs = savedExp ? [savedExp doubleValue] : 0;
        if (savedKey.length > 0 && expTs > [[NSDate date] timeIntervalSince1970]) {
            self->_expiryDate = [NSDate dateWithTimeIntervalSince1970:expTs];
            [self showFloatingBadgeAndExpiry];
            [self startExpiryMonitor];
            [self verifyKeyOnServer:savedKey silentAutoLogin:YES];
        } else {
            [self presentNonDismissibleAuthModal];
        }
    });
}

- (void)presentNonDismissibleAuthModal {
    UIWindow *win = [self keyOverlayWindow];
    if (_authCard) return;

    CGRect bounds = win.bounds;
    CGFloat cardWidth = MIN(340.0, bounds.size.width - 48.0);
    CGFloat cardHeight = 276.0;

    UIView *card = [[UIView alloc] initWithFrame:CGRectMake((bounds.size.width - cardWidth) / 2.0,
                                                          (bounds.size.height - cardHeight) / 2.0,
                                                          cardWidth,
                                                          cardHeight)];
    card.backgroundColor = [UIColor colorWithRed:0.05 green:0.08 blue:0.13 alpha:0.97];
    card.layer.cornerRadius = 16.0;
    card.layer.borderWidth = 1.5;
    card.layer.borderColor = [UIColor colorWithRed:0.75 green:0.25 blue:0.95 alpha:0.85].CGColor;
    card.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin |
                           UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleBottomMargin;

    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(16, 14, cardWidth - 32, 24)];
    title.text = @"ARIOS VIP";
    title.textColor = [UIColor whiteColor];
    title.font = [UIFont boldSystemFontOfSize:18];
    title.textAlignment = NSTextAlignmentCenter;
    [card addSubview:title];

    UILabel *subtitle = [[UILabel alloc] initWithFrame:CGRectMake(16, 38, cardWidth - 32, 20)];
    subtitle.text = ARLoc(@"Enter your license key to continue", @"Devam etmek için lisans key girin");
    subtitle.textColor = [UIColor colorWithWhite:0.75 alpha:1.0];
    subtitle.font = [UIFont systemFontOfSize:12];
    subtitle.textAlignment = NSTextAlignmentCenter;
    [card addSubview:subtitle];

    UITextField *tf = [[UITextField alloc] initWithFrame:CGRectMake(16, 68, cardWidth - 32, 42)];
    tf.placeholder = ARLoc(@"Enter key...", @"Key girin...");
    tf.textColor = [UIColor whiteColor];
    tf.backgroundColor = [UIColor colorWithRed:0.09 green:0.12 blue:0.18 alpha:1.0];
    tf.layer.cornerRadius = 10.0;
    tf.layer.borderWidth = 1.0;
    tf.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.16].CGColor;
    tf.font = [UIFont systemFontOfSize:13];
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.autocapitalizationType = UITextAutocapitalizationTypeNone;

    UIButton *pasteBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    pasteBtn.frame = CGRectMake(0, 0, 62, 38);
    [pasteBtn setTitle:ARLoc(@"📋 PASTE", @"📋 YAPIŞTIR") forState:UIControlStateNormal];
    [pasteBtn setTitleColor:[UIColor colorWithRed:0.75 green:0.78 blue:0.85 alpha:1.0] forState:UIControlStateNormal];
    pasteBtn.titleLabel.font = [UIFont systemFontOfSize:10 weight:UIFontWeightBold];
    [pasteBtn addTarget:self action:@selector(pasteKeyFromClipboard) forControlEvents:UIControlEventTouchUpInside];
    tf.rightView = pasteBtn;
    tf.rightViewMode = UITextFieldViewModeAlways;

    UIView *leftPad = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 10, 42)];
    tf.leftView = leftPad;
    tf.leftViewMode = UITextFieldViewModeAlways;

    [card addSubview:tf];
    _keyField = tf;

    UIButton *loginBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    loginBtn.frame = CGRectMake(16, 120, cardWidth - 32, 42);
    loginBtn.backgroundColor = [UIColor colorWithRed:0.06 green:0.75 blue:0.98 alpha:1.0];
    loginBtn.layer.cornerRadius = 10.0;
    [loginBtn setTitle:ARLoc(@"Login", @"Giriş") forState:UIControlStateNormal];
    [loginBtn setTitleColor:[UIColor colorWithRed:0.03 green:0.06 blue:0.10 alpha:1.0] forState:UIControlStateNormal];
    loginBtn.titleLabel.font = [UIFont boldSystemFontOfSize:15];
    [loginBtn addTarget:self action:@selector(submitKeyVerification) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:loginBtn];

    UIButton *supportBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    supportBtn.frame = CGRectMake(36, 170, cardWidth - 72, 34);
    supportBtn.backgroundColor = [UIColor colorWithRed:0.09 green:0.13 blue:0.20 alpha:1.0];
    supportBtn.layer.cornerRadius = 9.0;
    supportBtn.layer.borderWidth = 1.0;
    supportBtn.layer.borderColor = [UIColor colorWithRed:0.15 green:0.65 blue:0.95 alpha:0.5].CGColor;
    NSString *supportPrefix = ARLoc(@"Help: ", @"Destek: ");
    [supportBtn setTitle:[NSString stringWithFormat:@"✈️ %@@aremreee", supportPrefix] forState:UIControlStateNormal];
    [supportBtn setTitleColor:[UIColor colorWithRed:0.35 green:0.80 blue:1.0 alpha:1.0] forState:UIControlStateNormal];
    supportBtn.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightSemibold];
    [supportBtn addTarget:self action:@selector(openTelegramSupport) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:supportBtn];

    UILabel *status = [[UILabel alloc] initWithFrame:CGRectMake(16, 210, cardWidth - 32, 54)];
    status.numberOfLines = 2;
    status.textAlignment = NSTextAlignmentCenter;
    status.font = [UIFont systemFontOfSize:12 weight:UIFontWeightSemibold];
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
    [self verifyKeyOnServer:key silentAutoLogin:NO];
}

- (void)verifyKeyOnServer:(NSString *)key silentAutoLogin:(BOOL)silentAutoLogin {
    if (!silentAutoLogin && _statusLabel) {
        _statusLabel.textColor = [UIColor lightGrayColor];
        _statusLabel.text = ARLoc(@"Checking key...", @"Key kontrol ediliyor...");
    }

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
                if (silentAutoLogin) return;
                self->_statusLabel.textColor = [UIColor systemRedColor];
                self->_statusLabel.text = ARLoc(@"Invalid key", @"Key yanlış");
                return;
            }
            NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            BOOL isValid = [json[@"valid"] respondsToSelector:@selector(boolValue)] ? [json[@"valid"] boolValue] : NO;
            NSString *code = [json[@"code"] isKindOfClass:[NSString class]] ? json[@"code"].lowercaseString : @"";
            NSString *status = [json[@"status"] isKindOfClass:[NSString class]] ? json[@"status"].lowercaseString : @"";

            if (isValid || [code isEqualToString:@"ok"] || [status isEqualToString:@"onaylandı"] || [status isEqualToString:@"valid"] || [status isEqualToString:@"active"]) {
                NSTimeInterval expTs = [json[@"expires_ts"] doubleValue];
                if (expTs <= 0) {
                    expTs = [json[@"expires_at"] doubleValue];
                }
                if (expTs <= 0 && [json[@"expires_at"] isKindOfClass:[NSString class]]) {
                    NSDateFormatter *df = [[NSDateFormatter alloc] init];
                    df.dateFormat = @"yyyy-MM-dd HH:mm:ss";
                    NSDate *parsed = [df dateFromString:json[@"expires_at"]];
                    if (parsed) expTs = [parsed timeIntervalSince1970];
                }
                if (expTs <= 0) {
                    expTs = [[NSDate date] dateByAddingTimeInterval:86400].timeIntervalSince1970;
                }

                self->_expiryDate = [NSDate dateWithTimeIntervalSince1970:expTs];
                ARKeychainWrite(@"saved_key", key);
                ARKeychainWrite(@"saved_exp_ts", [NSString stringWithFormat:@"%.0f", expTs]);

                if (silentAutoLogin) {
                    [self updateExpiryLabel];
                    return;
                }

                NSString *welcomeMsg = ARIsTurkishLocale()
                    ? (([json[@"message_tr"] isKindOfClass:[NSString class]] && [json[@"message_tr"] length] > 0) ? json[@"message_tr"] : @"Hoşgeldiniz")
                    : (([json[@"message_en"] isKindOfClass:[NSString class]] && [json[@"message_en"] length] > 0) ? json[@"message_en"] : @"Welcome");

                self->_statusLabel.textColor = [UIColor systemGreenColor];
                self->_statusLabel.text = welcomeMsg;

                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    [self->_authCard removeFromSuperview];
                    self->_authCard = nil;
                    [self showFloatingBadgeAndExpiry];
                    [self startExpiryMonitor];
                });
            } else {
                ARKeychainClearSession();
                if (silentAutoLogin) {
                    [_expiryTimer invalidate];
                    [_floatingButton removeFromSuperview];
                    _floatingButton = nil;
                    [_expiryBanner removeFromSuperview];
                    _expiryBanner = nil;
                    [self presentNonDismissibleAuthModal];
                    return;
                }

                if ([code isEqualToString:@"expired"] || [status containsString:@"süresi"]) {
                    self->_statusLabel.textColor = [UIColor systemOrangeColor];
                    self->_statusLabel.text = ARLoc(@"Key Expired", @"Key Süresi Dolmuş");
                } else if ([code isEqualToString:@"inactive"] || [code isEqualToString:@"not_found"] || [status containsString:@"silindi"] || [status containsString:@"iptal"]) {
                    self->_statusLabel.textColor = [UIColor systemRedColor];
                    self->_statusLabel.text = ARLoc(@"Key Not Active", @"Key Aktif Değil");
                } else {
                    self->_statusLabel.textColor = [UIColor systemRedColor];
                    self->_statusLabel.text = ARLoc(@"Invalid key", @"Key yanlış");
                }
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
        UILabel *banner = [[UILabel alloc] initWithFrame:CGRectMake(14.0, bounds.size.height - 34.0, 310.0, 22.0)];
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
    NSString *prefix = ARLoc(@"ARIOS Key Expiry: ", @"ARIOS Key Bitiş Tarihi: ");
    _expiryBanner.text = [NSString stringWithFormat:@"  %@%@  ", prefix, dateStr];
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
        ARKeychainClearSession();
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
