import Foundation
import NetworkExtension

// Each connection takes a file, and a flow has two while it changes over. The system gives 256, and an app whose flow gets none is cut off.
var files = rlimit()
if getrlimit(RLIMIT_NOFILE, &files) == 0, files.rlim_cur < min(files.rlim_max, 10_240) {
    files.rlim_cur = min(files.rlim_max, 10_240)
    setrlimit(RLIMIT_NOFILE, &files)
}
autoreleasepool { NEProvider.startSystemExtensionMode() }
dispatchMain()
