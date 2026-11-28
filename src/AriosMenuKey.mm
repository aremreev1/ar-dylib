#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <QuartzCore/QuartzCore.h>
#include <sys/sysctl.h>
#include <unistd.h>

static const uint8_t kARMask = 0x6B;

static NSString *ARUnmask(const uint8_t *buf, size_t len) {
    NSMutableString *s = [NSMutableString stringWithCapacity:len];
    for (size_t i = 0; i < len; i++) {
        [s appendFormat:@"%c", (char)(buf[i] ^ kARMask)];
    }
    return s;
}

// "https://arios-vip.com/api/check_key.php"
static NSString *AREndpointURL(void) {
    static const uint8_t d[] = {
        0x03,0x1f,0x1f,0x1b,0x18,0x51,0x44,0x44,
        0x0a,0x19,0x02,0x04,0x18,0x46,0x1d,0x02,0x1b,0x45,
        0x08,0x04,0x06,0x44,0x0a,0x1b,0x02,0x44,
        0x08,0x03,0x0e,0x08,0x00,0x34,0x00,0x0e,0x12,0x45,
        0x1b,0x03,0x1b
    };
    return ARUnmask(d, sizeof(d));
}

// "https://arios-vip.com/images/ar.png"
static NSString *ARIconURL(void) {
    static const uint8_t d[] = {
        0x03,0x1f,0x1f,0x1b,0x18,0x51,0x44,0x44,
        0x0a,0x19,0x02,0x04,0x18,0x46,0x1d,0x02,0x1b,0x45,
        0x08,0x04,0x06,0x44,0x02,0x06,0x0a,0x0c,0x0e,0x18,0x44,
        0x0a,0x19,0x45,0x1b,0x05,0x0c
    };
    return ARUnmask(d, sizeof(d));
}

// "tg://resolve?domain=aremreee"
static NSString *ARTgAppURL(void) {
    static const uint8_t d[] = {
        0x1f,0x0c,0x51,0x44,0x44,0x19,0x0e,0x18,0x04,0x07,0x18,0x0e,0x56,
        0x0f,0x04,0x16,0x02,0x04,0x05,0x56,0x0a,0x19,0x0e,0x06,0x19,0x0e,0x0e,0x0e
    };
    return ARUnmask(d, sizeof(d));
}

// "https://t.me/aremreee"
static NSString *ARTgWebURL(void) {
    static const uint8_t d[] = {
        0x03,0x1f,0x1f,0x1b,0x18,0x51,0x44,0x44,
        0x1f,0x45,0x06,0x0e,0x44,0x0a,0x19,0x0e,0x06,0x19,0x0e,0x0e,0x0e
    };
    return ARUnmask(d, sizeof(d));
}

// "@aremreee"
static NSString *ARSupportHandle(void) {
    static const uint8_t d[] = {
        0x2b,0x0a,0x19,0x0e,0x06,0x19,0x0e,0x0e,0x0e
    };
    return ARUnmask(d, sizeof(d));
}

// "com.ariosvip.secure.vault"
static NSString *ARVaultService(void) {
    static const uint8_t d[] = {
        0x08,0x04,0x06,0x45,0x0a,0x19,0x02,0x04,0x18,0x1d,0x02,0x1b,0x45,
        0x18,0x0e,0x08,0x1e,0x19,0x0e,0x45,0x1d,0x0a,0x1e,0x07,0x1f
    };
    return ARUnmask(d, sizeof(d));
}

static BOOL ARIsTurkish(void) {
    NSString *lang = [[NSLocale preferredLanguages] firstObject] ?: @"en";
    return [lang.lowercaseString hasPrefix:@"tr"];
}

static NSString *ARText(NSString *en, NSString *tr) {
    return ARIsTurkish() ? tr : en;
}

static BOOL ARIsDebuggerAttached(void) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
    struct kinfo_proc info;
    size_t size = sizeof(info);
    memset(&info, 0, sizeof(info));
    if (sysctl(mib, 4, &info, &size, NULL, 0) == 0) {
        return (info.kp_proc.p_flag & P_TRACED) != 0;
    }
    return NO;
}

static BOOL ARHasProxyEnabled(void) {
    NSDictionary *proxySettings = CFBridgingRelease(CFNetworkCopySystemProxySettings());
    if (!proxySettings) return NO;
    return ([proxySettings[@"HTTPEnable"] boolValue] || [proxySettings[@"HTTPSEnable"] boolValue]);
}

static NSString *ARReadVault(NSString *key) {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: ARVaultService(),
        (__bridge id)kSecAttrAccount: key,
        (__bridge id)kSecReturnData: @YES
    };
    CFTypeRef outRef = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &outRef) == errSecSuccess && outRef) {
        NSData *data = (__bridge_transfer NSData *)outRef;
        NSString *val = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (val.length > 0) return val;
    }
    return nil;
}

static void ARWriteVault(NSString *key, NSString *val) {
    if (!val) return;
    NSData *data = [val dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *delQ = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: ARVaultService(),
        (__bridge id)kSecAttrAccount: key
    };
    SecItemDelete((__bridge CFDictionaryRef)delQ);

    NSDictionary *addQ = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: ARVaultService(),
        (__bridge id)kSecAttrAccount: key,
        (__bridge id)kSecValueData: data
    };
    SecItemAdd((__bridge CFDictionaryRef)addQ, NULL);
}

static void ARClearSessionVault(void) {
    for (NSString *k in @[@"auth_key", @"auth_exp", @"auth_sig"]) {
        NSDictionary *delQ = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: ARVaultService(),
            (__bridge id)kSecAttrAccount: k
        };
        SecItemDelete((__bridge CFDictionaryRef)delQ);
    }
}

static NSString *ARDeviceUUID(void) {
    NSString *existing = ARReadVault(@"udid_token");
    if (existing.length > 0) return existing;
    NSString *fresh = [[NSUUID UUID] UUIDString];
    ARWriteVault(@"udid_token", fresh);
    return fresh;
}

@interface ARFloatingIconView : UIView
@property (nonatomic, strong) UIImageView *imgView;
@property (nonatomic, copy) void (^onTap)(void);
@end

@implementation ARFloatingIconView

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.layer.cornerRadius = frame.size.width / 2.0;
        self.layer.masksToBounds = YES;
        self.layer.borderWidth = 1.5;
        self.layer.borderColor = [UIColor colorWithRed:0.15 green:0.78 blue:1.0 alpha:0.95].CGColor;
        self.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.72];

        _imgView = [[UIImageView alloc] initWithFrame:self.bounds];
        _imgView.contentMode = UIViewContentModeScaleAspectFill;
        _imgView.clipsToBounds = YES;
        [self addSubview:_imgView];

        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
        [self addGestureRecognizer:pan];

        UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(handleTap)];
        [self addGestureRecognizer:tap];

        [self fetchIcon];
    }
    return self;
}

- (void)fetchIcon {
    NSURL *url = [NSURL URLWithString:ARIconURL()];
    if (!url) return;
    [[[NSURLSession sharedSession] dataTaskWithURL:url completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        if (!data || err) return;
        UIImage *img = [UIImage imageWithData:data];
        if (!img) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            self.imgView.image = img;
        });
    }] resume];
}

- (void)handlePan:(UIPanGestureRecognizer *)pan {
    UIView *parent = self.superview;
    if (!parent) return;
    CGPoint delta = [pan translationInView:parent];
    CGPoint c = self.center;
    c.x += delta.x;
    c.y += delta.y;

    CGFloat padX = self.bounds.size.width * 0.5 + 8.0;
    CGFloat padY = self.bounds.size.height * 0.5 + 8.0;
    c.x = MIN(MAX(c.x, padX), parent.bounds.size.width - padX);
    c.y = MIN(MAX(c.y, padY), parent.bounds.size.height - padY);

    self.center = c;
    [pan setTranslation:CGPointZero inView:parent];
}

- (void)handleTap {
    if (self.onTap) self.onTap();
}

@end

@interface AriosMenuKeyManager : NSObject
@property (nonatomic, strong) UIWindow *overlayWin;
@property (nonatomic, strong) UIView *authCard;
@property (nonatomic, strong) UITextField *keyInput;
@property (nonatomic, strong) UILabel *statusLbl;
@property (nonatomic, strong) ARFloatingIconView *floatingIcon;
@property (nonatomic, strong) UILabel *expiryLbl;
@property (nonatomic, strong) NSTimer *watchTimer;
@property (nonatomic, strong) NSDate *expiresAt;
@property (nonatomic, assign) BOOL started;
@property (nonatomic, assign) NSInteger tickCounter;
@end

@implementation AriosMenuKeyManager

+ (instancetype)shared {
    static AriosMenuKeyManager *sharedInst;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        sharedInst = [[AriosMenuKeyManager alloc] init];
    });
    return sharedInst;
}

- (UIWindow *)overlayWindow {
    if (_overlayWin) return _overlayWin;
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
    w.windowLevel = UIWindowLevelAlert + 120;
    w.backgroundColor = [UIColor clearColor];
    w.rootViewController = [UIViewController new];
    w.hidden = NO;
    _overlayWin = w;
    return _overlayWin;
}

- (void)beginFlow {
    if (_started) return;
    _started = YES;

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (ARIsDebuggerAttached()) {
            exit(0);
        }
        NSString *savedKey = ARReadVault(@"auth_key");
        NSString *savedExp = ARReadVault(@"auth_exp");
        NSTimeInterval expTs = savedExp ? [savedExp doubleValue] : 0;

        if (savedKey.length > 0 && expTs > [[NSDate date] timeIntervalSince1970]) {
            self->_expiresAt = [NSDate dateWithTimeIntervalSince1970:expTs];
            [self showActiveOverlays];
            [self startWatchdog];
            [self verifyKey:savedKey silent:YES];
        } else {
            [self showAuthModal];
        }
    });
}

- (void)showAuthModal {
    if (_authCard) return;
    UIWindow *win = [self overlayWindow];
    CGRect b = win.bounds;

    CGFloat w = MIN(340.0, b.size.width - 44.0);
    CGFloat h = 282.0;

    UIView *card = [[UIView alloc] initWithFrame:CGRectMake((b.size.width - w) * 0.5,
                                                          (b.size.height - h) * 0.5,
                                                          w, h)];
    card.backgroundColor = [UIColor colorWithRed:0.05 green:0.08 blue:0.13 alpha:0.97];
    card.layer.cornerRadius = 16.0;
    card.layer.borderWidth = 1.8;
    card.layer.borderColor = [UIColor colorWithRed:0.20 green:0.78 blue:0.98 alpha:0.95].CGColor;
    card.layer.shadowColor = [UIColor colorWithRed:0.72 green:0.22 blue:0.95 alpha:1.0].CGColor;
    card.layer.shadowOffset = CGSizeZero;
    card.layer.shadowRadius = 14.0;
    card.layer.shadowOpacity = 0.85;
    card.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin |
                           UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleBottomMargin;

    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(16, 16, w - 32, 24)];
    title.text = @"ARIOS VIP";
    title.textColor = [UIColor whiteColor];
    title.font = [UIFont boldSystemFontOfSize:19];
    title.textAlignment = NSTextAlignmentCenter;
    [card addSubview:title];

    UILabel *sub = [[UILabel alloc] initWithFrame:CGRectMake(16, 42, w - 32, 20)];
    sub.text = ARText(@"Enter your license key to continue", @"Devam etmek için lisans key girin");
    sub.textColor = [UIColor colorWithWhite:0.76 alpha:1.0];
    sub.font = [UIFont systemFontOfSize:12];
    sub.textAlignment = NSTextAlignmentCenter;
    [card addSubview:sub];

    UITextField *tf = [[UITextField alloc] initWithFrame:CGRectMake(16, 72, w - 32, 44)];
    tf.placeholder = ARText(@"Enter key...", @"Key girin...");
    tf.textColor = [UIColor whiteColor];
    tf.attributedPlaceholder = [[NSAttributedString alloc] initWithString:tf.placeholder
                                                               attributes:@{NSForegroundColorAttributeName: [UIColor colorWithWhite:0.55 alpha:1.0]}];
    tf.backgroundColor = [UIColor colorWithRed:0.08 green:0.11 blue:0.17 alpha:1.0];
    tf.layer.cornerRadius = 10.0;
    tf.layer.borderWidth = 1.0;
    tf.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.22].CGColor;
    tf.font = [UIFont systemFontOfSize:13];
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.autocapitalizationType = UITextAutocapitalizationTypeNone;

    UIButton *pasteBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    pasteBtn.frame = CGRectMake(0, 0, 58, 40);
    [pasteBtn setTitle:ARText(@"📋\nPASTE", @"📋\nYAPIŞTIR") forState:UIControlStateNormal];
    pasteBtn.titleLabel.numberOfLines = 2;
    pasteBtn.titleLabel.textAlignment = NSTextAlignmentCenter;
    [pasteBtn setTitleColor:[UIColor colorWithRed:0.75 green:0.80 blue:0.88 alpha:1.0] forState:UIControlStateNormal];
    pasteBtn.titleLabel.font = [UIFont systemFontOfSize:9 weight:UIFontWeightBold];
    [pasteBtn addTarget:self action:@selector(pasteKey) forControlEvents:UIControlEventTouchUpInside];
    tf.rightView = pasteBtn;
    tf.rightViewMode = UITextFieldViewModeAlways;

    tf.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 12, 44)];
    tf.leftViewMode = UITextFieldViewModeAlways;

    [card addSubview:tf];
    _keyInput = tf;

    UIButton *loginBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    loginBtn.frame = CGRectMake(16, 126, w - 32, 42);
    loginBtn.backgroundColor = [UIColor colorWithRed:0.15 green:0.78 blue:0.96 alpha:1.0];
    loginBtn.layer.cornerRadius = 10.0;
    [loginBtn setTitle:ARText(@"Login", @"Giriş") forState:UIControlStateNormal];
    [loginBtn setTitleColor:[UIColor colorWithRed:0.04 green:0.07 blue:0.12 alpha:1.0] forState:UIControlStateNormal];
    loginBtn.titleLabel.font = [UIFont boldSystemFontOfSize:15];
    [loginBtn addTarget:self action:@selector(onLoginTap) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:loginBtn];

    UIButton *tgBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    tgBtn.frame = CGRectMake(44, 178, w - 88, 34);
    tgBtn.backgroundColor = [UIColor colorWithRed:0.08 green:0.12 blue:0.19 alpha:1.0];
    tgBtn.layer.cornerRadius = 9.0;
    tgBtn.layer.borderWidth = 1.0;
    tgBtn.layer.borderColor = [UIColor colorWithRed:0.20 green:0.72 blue:0.95 alpha:0.65].CGColor;
    NSString *prefix = ARText(@"Help: ", @"Destek: ");
    [tgBtn setTitle:[NSString stringWithFormat:@"✈️ %@%@", prefix, ARSupportHandle()] forState:UIControlStateNormal];
    [tgBtn setTitleColor:[UIColor colorWithRed:0.35 green:0.82 blue:1.0 alpha:1.0] forState:UIControlStateNormal];
    tgBtn.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightSemibold];
    [tgBtn addTarget:self action:@selector(openSupport) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:tgBtn];

    UILabel *st = [[UILabel alloc] initWithFrame:CGRectMake(16, 218, w - 32, 52)];
    st.numberOfLines = 2;
    st.textAlignment = NSTextAlignmentCenter;
    st.font = [UIFont systemFontOfSize:12 weight:UIFontWeightSemibold];
    st.textColor = [UIColor lightGrayColor];
    [card addSubview:st];
    _statusLbl = st;

    [win.rootViewController.view addSubview:card];
    _authCard = card;
}

- (void)openSupport {
    NSURL *appUrl = [NSURL URLWithString:ARTgAppURL()];
    NSURL *webUrl = [NSURL URLWithString:ARTgWebURL()];
    UIApplication *app = [UIApplication sharedApplication];
    if (appUrl && [app canOpenURL:appUrl]) {
        [app openURL:appUrl options:@{} completionHandler:nil];
    } else if (webUrl) {
        [app openURL:webUrl options:@{} completionHandler:nil];
    }
}

- (void)pasteKey {
    NSString *clip = [UIPasteboard generalPasteboard].string ?: @"";
    _keyInput.text = [clip stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

- (void)onLoginTap {
    NSString *rawKey = [_keyInput.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (rawKey.length == 0) {
        _statusLbl.textColor = [UIColor systemRedColor];
        _statusLbl.text = ARText(@"Invalid key", @"Key yanlış");
        return;
    }
    [self verifyKey:rawKey silent:NO];
}

- (void)verifyKey:(NSString *)key silent:(BOOL)silent {
    if (ARHasProxyEnabled()) {
        if (!silent && _statusLbl) {
            _statusLbl.textColor = [UIColor systemRedColor];
            _statusLbl.text = ARText(@"Invalid key", @"Key yanlış");
        }
        return;
    }

    if (!silent && _statusLbl) {
        _statusLbl.textColor = [UIColor lightGrayColor];
        _statusLbl.text = ARText(@"Checking key...", @"Key kontrol ediliyor...");
    }

    NSURL *url = [NSURL URLWithString:AREndpointURL()];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 12.0;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];

    NSDictionary *body = @{
        @"key": key,
        @"device_id": ARDeviceUUID(),
        @"platform": @"iOS"
    };
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];

    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (err || !data) {
                if (!silent && self->_statusLbl) {
                    self->_statusLbl.textColor = [UIColor systemRedColor];
                    self->_statusLbl.text = ARText(@"Invalid key", @"Key yanlış");
                }
                return;
            }

            NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if (![json isKindOfClass:[NSDictionary class]]) {
                if (!silent && self->_statusLbl) {
                    self->_statusLbl.textColor = [UIColor systemRedColor];
                    self->_statusLbl.text = ARText(@"Invalid key", @"Key yanlış");
                }
                return;
            }

            BOOL valid = [json[@"valid"] respondsToSelector:@selector(boolValue)] ? [json[@"valid"] boolValue] : NO;
            id rawCode = json[@"code"];
            id rawStatus = json[@"status"];
            NSString *code = [rawCode isKindOfClass:[NSString class]] ? [((NSString *)rawCode) lowercaseString] : @"";
            NSString *status = [rawStatus isKindOfClass:[NSString class]] ? [((NSString *)rawStatus) lowercaseString] : @"";

            if (valid || [code isEqualToString:@"ok"] || [status isEqualToString:@"onaylandı"] || [status isEqualToString:@"valid"] || [status isEqualToString:@"active"]) {
                NSTimeInterval expTs = [json[@"expires_ts"] respondsToSelector:@selector(doubleValue)] ? [json[@"expires_ts"] doubleValue] : 0;
                if (expTs <= 0 && [json[@"expires_at"] respondsToSelector:@selector(doubleValue)]) {
                    expTs = [json[@"expires_at"] doubleValue];
                }
                if (expTs <= 0 && [json[@"expires_at"] isKindOfClass:[NSString class]]) {
                    NSDateFormatter *df = [[NSDateFormatter alloc] init];
                    df.dateFormat = @"yyyy-MM-dd HH:mm:ss";
                    NSDate *d = [df dateFromString:(NSString *)json[@"expires_at"]];
                    if (d) expTs = [d timeIntervalSince1970];
                }
                if (expTs <= 0) {
                    expTs = [[NSDate date] dateByAddingTimeInterval:86400].timeIntervalSince1970;
                }

                self->_expiresAt = [NSDate dateWithTimeIntervalSince1970:expTs];
                ARWriteVault(@"auth_key", key);
                ARWriteVault(@"auth_exp", [NSString stringWithFormat:@"%.0f", expTs]);

                if (silent) {
                    [self refreshExpiryText];
                    return;
                }

                id msgTr = json[@"message_tr"];
                id msgEn = json[@"message_en"];
                NSString *welcome = ARIsTurkish()
                    ? (([msgTr isKindOfClass:[NSString class]] && [((NSString *)msgTr) length] > 0) ? (NSString *)msgTr : @"Hoşgeldiniz")
                    : (([msgEn isKindOfClass:[NSString class]] && [((NSString *)msgEn) length] > 0) ? (NSString *)msgEn : @"Welcome");

                self->_statusLbl.textColor = [UIColor systemGreenColor];
                self->_statusLbl.text = welcome;

                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    [self->_authCard removeFromSuperview];
                    self->_authCard = nil;
                    [self showActiveOverlays];
                    [self startWatchdog];
                });
            } else {
                ARClearSessionVault();
                if (silent) {
                    [self->_watchTimer invalidate];
                    [self->_floatingIcon removeFromSuperview];
                    self->_floatingIcon = nil;
                    [self->_expiryLbl removeFromSuperview];
                    self->_expiryLbl = nil;
                    [self showAuthModal];
                    return;
                }

                if ([code isEqualToString:@"expired"] || [status containsString:@"süresi"]) {
                    self->_statusLbl.textColor = [UIColor systemOrangeColor];
                    self->_statusLbl.text = ARText(@"Key Expired", @"Key Süresi Dolmuş");
                } else if ([code isEqualToString:@"device_limit_reached"]) {
                    self->_statusLbl.textColor = [UIColor systemRedColor];
                    self->_statusLbl.text = ARText(@"Device Limit Reached", @"Cihaz Limiti Doldu");
                } else if ([code isEqualToString:@"inactive"] || [code isEqualToString:@"not_found"] || [status containsString:@"silindi"] || [status containsString:@"iptal"]) {
                    self->_statusLbl.textColor = [UIColor systemRedColor];
                    self->_statusLbl.text = ARText(@"Key Not Active", @"Key Aktif Değil");
                } else {
                    self->_statusLbl.textColor = [UIColor systemRedColor];
                    self->_statusLbl.text = ARText(@"Invalid key", @"Key yanlış");
                }
            }
        });
    }] resume];
}

- (void)showActiveOverlays {
    UIWindow *win = [self overlayWindow];
    CGRect b = win.bounds;

    if (!_floatingIcon) {
        CGFloat sz = 54.0;
        ARFloatingIconView *icon = [[ARFloatingIconView alloc] initWithFrame:CGRectMake(b.size.width - sz - 24.0,
                                                                                        b.size.height * 0.5 - sz * 0.5,
                                                                                        sz, sz)];
        __weak typeof(self) weakSelf = self;
        icon.onTap = ^{
            [weakSelf handleIconTap];
        };
        [win.rootViewController.view addSubview:icon];
        _floatingIcon = icon;
    }

    if (!_expiryLbl) {
        UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(14.0, b.size.height - 34.0, 320.0, 22.0)];
        lbl.font = [UIFont boldSystemFontOfSize:11.0];
        lbl.textColor = [UIColor whiteColor];
        lbl.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.55];
        lbl.layer.cornerRadius = 6.0;
        lbl.layer.masksToBounds = YES;
        lbl.autoresizingMask = UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleRightMargin;
        [win.rootViewController.view addSubview:lbl];
        _expiryLbl = lbl;
    }

    [self refreshExpiryText];
}

- (void)refreshExpiryText {
    NSDateFormatter *fmt = [[NSDateFormatter alloc] init];
    fmt.dateFormat = @"yyyy-MM-dd HH:mm";
    NSString *dt = _expiresAt ? [fmt stringFromDate:_expiresAt] : @"-";
    NSString *prefix = ARText(@"ARIOS Key Expiry: ", @"ARIOS Key Bitiş Tarihi: ");
    _expiryLbl.text = [NSString stringWithFormat:@"  %@%@  ", prefix, dt];
}

- (void)startWatchdog {
    [_watchTimer invalidate];
    _tickCounter = 0;
    _watchTimer = [NSTimer scheduledTimerWithTimeInterval:5.0
                                                 target:self
                                               selector:@selector(onWatchTick)
                                               userInfo:nil
                                                repeats:YES];
}

- (void)onWatchTick {
    _tickCounter++;
    if (ARIsDebuggerAttached() || !_expiresAt || [[NSDate date] compare:_expiresAt] != NSOrderedAscending) {
        [_watchTimer invalidate];
        ARClearSessionVault();
        [_floatingIcon removeFromSuperview];
        _floatingIcon = nil;
        exit(0);
    }
    if (_tickCounter % 12 == 0) {
        NSString *savedKey = ARReadVault(@"auth_key");
        if (savedKey.length > 0) {
            [self verifyKey:savedKey silent:YES];
        }
    }
}

- (void)handleIconTap {
    [self showResetGuestBanner];
    [[NSNotificationCenter defaultCenter] postNotificationName:@"AriosDoubleThreeFingerTapNotification" object:nil];
}

- (void)showResetGuestBanner {
    UIWindow *win = [self overlayWindow];
    CGFloat w = 180.0;
    CGFloat h = 34.0;
    CGFloat cx = win.bounds.size.width * 0.5;
    UILabel *banner = [[UILabel alloc] initWithFrame:CGRectMake(cx - w * 0.5, 28.0, w, h)];
    banner.text = @"Reset Guest";
    banner.textAlignment = NSTextAlignmentCenter;
    banner.textColor = [UIColor whiteColor];
    banner.font = [UIFont boldSystemFontOfSize:13.0];
    banner.layer.cornerRadius = 10.0;
    banner.layer.masksToBounds = YES;
    banner.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin | UIViewAutoresizingFlexibleBottomMargin;

    CAGradientLayer *grad = [CAGradientLayer layer];
    grad.frame = banner.bounds;
    grad.colors = @[
        (id)[UIColor colorWithRed:0.92 green:0.18 blue:0.12 alpha:0.95].CGColor,
        (id)[UIColor colorWithRed:1.0 green:0.48 blue:0.08 alpha:0.95].CGColor
    ];
    grad.startPoint = CGPointMake(0, 0.5);
    grad.endPoint = CGPointMake(1, 0.5);
    [banner.layer insertSublayer:grad atIndex:0];

    [win.rootViewController.view addSubview:banner];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [banner removeFromSuperview];
    });
}

@end

__attribute__((constructor))
static void AriosEntry(void) {
    [[AriosMenuKeyManager shared] beginFlow];
}
