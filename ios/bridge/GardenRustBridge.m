// Thin Objective-C bridge connecting iOS UIKit (ModGarden) to Rust `libgarden_core.a`.
// Link with: -lgarden_core -lz -framework Foundation -framework UIKit

#import <Foundation/Foundation.h>
#import "../include/garden_core.h"

static NSDictionary *gardenDecodeJsonAndFree(char *raw) {
    if (!raw) return @{@"ok": @NO, @"error": @"Null response from Rust core"};
    NSData *data = [NSData dataWithBytes:raw length:strlen(raw)];
    garden_free_string(raw);
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    return [obj isKindOfClass:NSDictionary.class] ? (NSDictionary *)obj : @{@"ok": @NO, @"error": @"Invalid JSON"};
}

@interface GardenRustBridge : NSObject
+ (NSString *)coreVersion;
+ (NSString *)loadLanguageFromDocs:(NSString *)docsPath;
+ (BOOL)setLanguage:(NSString *)langCode docsPath:(NSString *)docsPath;
+ (GardenRamSnapshot)sampleRam;
+ (NSDictionary *)probeLocalNetwork:(NSString *)appName;
+ (NSDictionary *)scanModsInDocs:(NSString *)docsPath;
+ (NSDictionary *)installModZip:(NSString *)zipPath docsPath:(NSString *)docsPath supportDir:(NSString *)supportDir;
+ (NSDictionary *)setModAtPath:(NSString *)modPath enabled:(BOOL)enabled;
+ (NSInteger)fixApfsInDocs:(NSString *)docsPath;
+ (NSDictionary *)listSavesInDocs:(NSString *)docsPath;
+ (NSDictionary *)importSaveZip:(NSString *)zipPath docsPath:(NSString *)docsPath;
+ (NSDictionary *)exportSaveFolder:(NSString *)folderName docsPath:(NSString *)docsPath outZip:(NSString *)outZip;
+ (NSDictionary *)undoLastInstallInDocs:(NSString *)docsPath supportDir:(NSString *)supportDir force:(BOOL)force;
@end

@implementation GardenRustBridge

+ (NSString *)coreVersion {
    char *v = garden_core_version();
    if (!v) return @"0.0.0";
    NSString *s = [NSString stringWithUTF8String:v];
    garden_free_string(v);
    return s;
}

+ (NSString *)loadLanguageFromDocs:(NSString *)docsPath {
    char *c = garden_lang_load(docsPath.fileSystemRepresentation);
    if (!c) return @"en";
    NSString *s = [NSString stringWithUTF8String:c];
    garden_free_string(c);
    return s;
}

+ (BOOL)setLanguage:(NSString *)langCode docsPath:(NSString *)docsPath {
    return garden_lang_set(langCode.UTF8String, docsPath.fileSystemRepresentation) == 0;
}

+ (GardenRamSnapshot)sampleRam {
    return garden_ram_sample();
}

+ (NSDictionary *)probeLocalNetwork:(NSString *)appName {
    return gardenDecodeJsonAndFree(garden_network_probe_json(appName.UTF8String));
}

+ (NSDictionary *)scanModsInDocs:(NSString *)docsPath {
    return gardenDecodeJsonAndFree(garden_mods_scan_json(docsPath.fileSystemRepresentation));
}

+ (NSDictionary *)installModZip:(NSString *)zipPath docsPath:(NSString *)docsPath supportDir:(NSString *)supportDir {
    return gardenDecodeJsonAndFree(garden_mods_install_zip_json(
        docsPath.fileSystemRepresentation,
        zipPath.fileSystemRepresentation,
        supportDir ? supportDir.fileSystemRepresentation : NULL
    ));
}

+ (NSDictionary *)setModAtPath:(NSString *)modPath enabled:(BOOL)enabled {
    return gardenDecodeJsonAndFree(garden_mods_set_enabled(modPath.fileSystemRepresentation, enabled));
}

+ (NSInteger)fixApfsInDocs:(NSString *)docsPath {
    return (NSInteger)garden_mods_fix_apfs(docsPath.fileSystemRepresentation);
}

+ (NSDictionary *)listSavesInDocs:(NSString *)docsPath {
    return gardenDecodeJsonAndFree(garden_saves_list_json(docsPath.fileSystemRepresentation));
}

+ (NSDictionary *)importSaveZip:(NSString *)zipPath docsPath:(NSString *)docsPath {
    return gardenDecodeJsonAndFree(garden_saves_import_zip_json(
        docsPath.fileSystemRepresentation,
        zipPath.fileSystemRepresentation
    ));
}

+ (NSDictionary *)exportSaveFolder:(NSString *)folderName docsPath:(NSString *)docsPath outZip:(NSString *)outZip {
    return gardenDecodeJsonAndFree(garden_saves_export_zip_json(
        docsPath.fileSystemRepresentation,
        folderName.UTF8String,
        outZip.fileSystemRepresentation
    ));
}

+ (NSDictionary *)undoLastInstallInDocs:(NSString *)docsPath supportDir:(NSString *)supportDir force:(BOOL)force {
    return gardenDecodeJsonAndFree(garden_history_undo_json(
        supportDir.fileSystemRepresentation,
        docsPath.fileSystemRepresentation,
        force
    ));
}

@end
