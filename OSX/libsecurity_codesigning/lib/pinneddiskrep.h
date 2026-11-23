// A private, read-only representation of an already selected executable object.
#ifndef _H_PINNEDDISKREP
#define _H_PINNEDDISKREP

#include "diskrep.h"
#include "CSCommon.h"
#include <sys/stat.h>

namespace Security {
namespace CodeSigning {

class PinnedDiskRep final : public FilterRep {
public:
    PinnedDiskRep(DiskRep *original, int expectedDescriptor) : FilterRep(original) {
        UnixPlusPlus::FileDesc::UnixStat expected, actual;
        UnixPlusPlus::FileDesc(expectedDescriptor).fstat(expected);
        original->fd().fstat(actual);
        if (!S_ISREG(actual.st_mode) || actual.st_dev != expected.st_dev || actual.st_ino != expected.st_ino)
            MacOSError::throwMe(errSecCSStaticCodeChanged);
    }

    // Pinning does not replace any signature components or make code detached.
    DiskRep *base() override { return this; }
    CFDataRef component(CodeDirectory::SpecialSlot slot) override {
        return original()->component(slot);
    }
    void registerStapledTicket() override { original()->registerStapledTicket(); }
    CFDictionaryRef copyDiskRepInformation() override { return original()->copyDiskRepInformation(); }
    bool appleInternalForcePlatform() const override { return original()->appleInternalForcePlatform(); }

    // Keep the opened object and its metadata together across validity resets.
    void flush() override { }

    static PinnedDiskRep *find(DiskRep *representation) {
        while (representation) {
            if (auto pinned = dynamic_cast<PinnedDiskRep *>(representation))
                return pinned;
            DiskRep *next = representation->base();
            if (next == representation)
                break;
            representation = next;
        }
        return nullptr;
    }
};

} // namespace CodeSigning
} // namespace Security

#endif
