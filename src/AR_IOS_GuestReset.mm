#import <Foundation/Foundation.h>
#import <Security/Security.h>

// Sadece misafir hesabı (guest) kimlik/oturum kayıtlarını temizler;
// oyunun indirilmiş harita (Pak/Saved/Paks) veya önbellek verilerine dokunmaz.
extern "C" void AR_IOS_ResetGuestOnly(void) {
    NSUserDefaults *defs = [NSUserDefaults standardUserDefaults];
    NSDictionary *allDict = [defs dictionaryRepresentation];
    for (NSString *k in allDict.allKeys) {
        NSString *lk = k.lowercaseString;
        if ([lk containsString:@"guest"] || [lk containsString:@"openid"] ||
            [lk containsString:@"account"] || [lk containsString:@"session"] ||
            [lk containsString:@"login"] || [lk containsString:@"token"]) {
            if (![lk containsString:@"map"] && ![lk containsString:@"download"] &&
                ![lk containsString:@"pak"] && ![lk containsString:@"quality"]) {
                [defs removeObjectForKey:k];
            }
        }
    }
    [defs synchronize];

    NSArray *secClasses = @[
        (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecClassInternetPassword
    ];
    for (id cls in secClasses) {
        NSDictionary *q = @{
            (__bridge id)kSecClass: cls,
            (__bridge id)kSecReturnAttributes: @YES,
            (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll
        };
        CFTypeRef res = NULL;
        if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &res) == errSecSuccess && res) {
            NSArray *items = (__bridge_transfer NSArray *)res;
            for (NSDictionary *item in items) {
                NSString *acct = [item[(__bridge id)kSecAttrAccount] isKindOfClass:[NSString class]] ? item[(__bridge id)kSecAttrAccount] : @"";
                NSString *svc  = [item[(__bridge id)kSecAttrService] isKindOfClass:[NSString class]] ? item[(__bridge id)kSecAttrService] : @"";
                NSString *comb = [[NSString stringWithFormat:@"%@ %@", acct, svc] lowercaseString];
                if ([comb containsString:@"guest"] || [comb containsString:@"session"] ||
                    [comb containsString:@"token"] || [comb containsString:@"auth"]) {
                    NSDictionary *delItem = @{
                        (__bridge id)kSecClass: cls,
                        (__bridge id)kSecAttrAccount: acct,
                        (__bridge id)kSecAttrService: svc
                    };
                    SecItemDelete((__bridge CFDictionaryRef)delItem);
                }
            }
        }
    }
}
