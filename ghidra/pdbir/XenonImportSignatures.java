package pdbir;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.BooleanDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.SignedDWordDataType;
import ghidra.program.model.data.SignedQWordDataType;
import ghidra.program.model.data.SignedWordDataType;
import ghidra.program.model.data.UnsignedCharDataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.data.UnsignedShortDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.data.WideCharDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Library;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalManager;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * Applies standard Xbox 360 {@code xboxkrnl.exe}, {@code xam.xex}, and
 * CRT/runtime assembly function signatures when PDB signature info is missing
 * or only contains an untyped placeholder.
 */
public final class XenonImportSignatures {

    private static final class SigSpec {
        final String returnType;
        final boolean varArgs;
        final boolean noReturn;
        final String[] paramSpecs;

        SigSpec(String returnType, boolean varArgs, boolean noReturn, String... paramSpecs) {
            this.returnType = returnType;
            this.varArgs = varArgs;
            this.noReturn = noReturn;
            this.paramSpecs = paramSpecs;
        }
    }

    private static final Map<String, SigSpec> SIGNATURES = buildSignatures();

    private XenonImportSignatures() {
    }

    private static void sig(Map<String, SigSpec> m, String name, String ret, String... params) {
        m.put(name, new SigSpec(ret, false, false, params));
    }

    private static void sigVarArgs(Map<String, SigSpec> m, String name, String ret, String... params) {
        m.put(name, new SigSpec(ret, true, false, params));
    }

    private static void sigNoReturn(Map<String, SigSpec> m, String name, String ret, String... params) {
        m.put(name, new SigSpec(ret, false, true, params));
    }

    private static Map<String, SigSpec> buildSignatures() {
        Map<String, SigSpec> m = new LinkedHashMap<>();

        // Debugging / Runtime / Pool / Threads
        sig(m, "DbgBreakPoint", "void");
        sigVarArgs(m, "DbgPrint", "ULONG", "PCSTR Format");
        sig(m, "ExAllocatePoolTypeWithTag", "PVOID", "ULONG NumberOfBytes", "ULONG Tag", "ULONG PoolType");
        sig(m, "ExCreateThread", "NTSTATUS", "PHANDLE ThreadHandle", "ULONG StackSize", "PULONG ThreadId",
                "PVOID ApiThreadStartup", "PKSTART_ROUTINE StartAddress", "PVOID StartContext", "ULONG CreationFlags");
        sig(m, "ExFreePool", "void", "PVOID P");
        sig(m, "ExGetXConfigSetting", "NTSTATUS", "USHORT Category", "USHORT Setting", "PVOID Buffer",
                "USHORT SizeOfBuffer", "PUSHORT RequiredSize");
        sig(m, "ExRegisterTitleTerminateNotification", "void", "PVOID Registration", "BOOLEAN Create");
        sigNoReturn(m, "ExTerminateThread", "NTSTATUS", "NTSTATUS ExitCode");
        sigNoReturn(m, "HalReturnToFirmware", "void", "ULONG Routine");

        // I/O
        sig(m, "IoCheckShareAccess", "NTSTATUS", "ULONG DesiredAccess", "ULONG DesiredShareAccess",
                "PVOID FileObject", "PVOID ShareAccess", "BOOLEAN Update");
        sig(m, "IoCompleteRequest", "void", "PVOID Irp", "CHAR PriorityBoost");
        sig(m, "IoCreateDevice", "NTSTATUS", "PVOID DriverObject", "ULONG DeviceExtensionSize", "PSTRING DeviceName",
                "ULONG DeviceType", "BOOLEAN Exclusive", "PVOID *DeviceObject");
        sig(m, "IoDeleteDevice", "void", "PVOID DeviceObject");
        sig(m, "IoInvalidDeviceRequest", "NTSTATUS", "PVOID DeviceObject", "PVOID Irp");
        sig(m, "IoRemoveShareAccess", "void", "PVOID FileObject", "PVOID ShareAccess");
        sig(m, "IoSetShareAccess", "void", "ULONG DesiredAccess", "ULONG DesiredShareAccess",
                "PVOID FileObject", "PVOID ShareAccess");

        // Kernel Synchronization / Spinlocks / Timers / L2
        sig(m, "KeAcquireSpinLockAtRaisedIrql", "void", "PULONG SpinLock");
        sigNoReturn(m, "KeBugCheck", "void", "ULONG BugCheckCode");
        sigNoReturn(m, "KeBugCheckEx", "void", "ULONG BugCheckCode", "ULONG BugCheckParameter1",
                "ULONG BugCheckParameter2", "ULONG BugCheckParameter3", "ULONG BugCheckParameter4");
        sig(m, "KeDelayExecutionThread", "NTSTATUS", "CHAR WaitMode", "BOOLEAN Alertable", "PLARGE_INTEGER Interval");
        sig(m, "KeEnableFpuExceptions", "BOOLEAN", "BOOLEAN Enable");
        sig(m, "KeEnterCriticalRegion", "void");
        sig(m, "KeGetCurrentProcessType", "UCHAR");
        sig(m, "KeLeaveCriticalRegion", "void");
        sig(m, "KeLockL2", "BOOLEAN", "ULONG WayMask", "PVOID Address", "ULONG Size", "ULONG Flags", "PVOID LockData");
        sig(m, "KeQueryBasePriorityThread", "LONG", "PKTHREAD Thread");
        sig(m, "KeQueryPerformanceFrequency", "ULONGLONG");
        sig(m, "KeQuerySystemTime", "void", "PLARGE_INTEGER CurrentTime");
        sig(m, "KeReleaseSpinLockFromRaisedIrql", "void", "PULONG SpinLock");
        sig(m, "KeResetEvent", "LONG", "PKEVENT Event");
        sig(m, "KeSetAffinityThread", "ULONG", "PKTHREAD Thread", "ULONG Affinity");
        sig(m, "KeSetBasePriorityThread", "LONG", "PKTHREAD Thread", "LONG Increment");
        sig(m, "KeSetDisableBoostThread", "BOOLEAN", "PKTHREAD Thread", "BOOLEAN Disable");
        sig(m, "KeSetEvent", "LONG", "PKEVENT Event", "LONG Increment", "BOOLEAN Wait");
        sig(m, "KeUnlockL2", "void", "ULONG WayMask");
        sig(m, "KeWaitForMultipleObjects", "NTSTATUS", "ULONG Count", "PVOID *Object", "ULONG WaitType",
                "ULONG WaitReason", "CHAR WaitMode", "BOOLEAN Alertable", "PLARGE_INTEGER Timeout", "PVOID WaitBlockArray");
        sig(m, "KeWaitForSingleObject", "NTSTATUS", "PVOID Object", "ULONG WaitReason", "CHAR WaitMode",
                "BOOLEAN Alertable", "PLARGE_INTEGER Timeout");
        sig(m, "KfAcquireSpinLock", "UCHAR", "PULONG SpinLock");
        sig(m, "KfReleaseSpinLock", "void", "PULONG SpinLock", "UCHAR NewIrql");

        // Memory Manager
        sig(m, "MmAllocatePhysicalMemoryEx", "PVOID", "ULONG Flags", "ULONG NumberOfBytes", "ULONG Protect",
                "ULONG LowestAcceptableAddress", "ULONG HighestAcceptableAddress", "ULONG Alignment");
        sig(m, "MmFreePhysicalMemory", "void", "ULONG Type", "PVOID BaseAddress");
        sig(m, "MmGetPhysicalAddress", "ULONG", "PVOID BaseAddress");
        sig(m, "MmMapIoSpace", "PVOID", "ULONG PhysicalAddress", "ULONG NumberOfBytes", "ULONG Protect");
        sig(m, "MmQueryAddressProtect", "ULONG", "PVOID VirtualAddress");
        sig(m, "MmQueryStatistics", "NTSTATUS", "PVOID MemoryStatistics");

        // Network
        sig(m, "NetDll_WSACleanup", "int", "ULONG CallerVersion");
        sig(m, "NetDll_WSAStartup", "int", "ULONG CallerVersion", "WORD VersionRequested", "PVOID WSAData");

        // Nt* System Services
        sig(m, "NtAllocateVirtualMemory", "NTSTATUS", "PVOID *BaseAddress", "PULONG RegionSize",
                "ULONG AllocationType", "ULONG Protect", "ULONG MemoryRegionType");
        sig(m, "NtClearEvent", "NTSTATUS", "HANDLE EventHandle");
        sig(m, "NtClose", "NTSTATUS", "HANDLE Handle");
        sig(m, "NtCreateEvent", "NTSTATUS", "PHANDLE EventHandle", "POBJECT_ATTRIBUTES ObjectAttributes",
                "ULONG EventType", "BOOLEAN InitialState");
        sig(m, "NtCreateFile", "NTSTATUS", "PHANDLE FileHandle", "ULONG DesiredAccess",
                "POBJECT_ATTRIBUTES ObjectAttributes", "PIO_STATUS_BLOCK IoStatusBlock", "PLARGE_INTEGER AllocationSize",
                "ULONG FileAttributes", "ULONG ShareAccess", "ULONG CreateDisposition", "ULONG CreateOptions");
        sig(m, "NtCreateSemaphore", "NTSTATUS", "PHANDLE SemaphoreHandle", "POBJECT_ATTRIBUTES ObjectAttributes",
                "LONG InitialCount", "LONG MaximumCount");
        sig(m, "NtDuplicateObject", "NTSTATUS", "HANDLE SourceHandle", "PHANDLE TargetHandle", "ULONG Options");
        sig(m, "NtFlushBuffersFile", "NTSTATUS", "HANDLE FileHandle", "PIO_STATUS_BLOCK IoStatusBlock");
        sig(m, "NtFreeVirtualMemory", "NTSTATUS", "PVOID *BaseAddress", "PULONG RegionSize", "ULONG FreeType");
        sig(m, "NtOpenFile", "NTSTATUS", "PHANDLE FileHandle", "ULONG DesiredAccess",
                "POBJECT_ATTRIBUTES ObjectAttributes", "PIO_STATUS_BLOCK IoStatusBlock", "ULONG ShareAccess",
                "ULONG OpenOptions");
        sig(m, "NtQueryDirectoryFile", "NTSTATUS", "HANDLE FileHandle", "HANDLE Event", "PVOID ApcRoutine",
                "PVOID ApcContext", "PIO_STATUS_BLOCK IoStatusBlock", "PVOID FileInformation", "ULONG Length",
                "PSTRING FileName", "BOOLEAN RestartScan");
        sig(m, "NtQueryFullAttributesFile", "NTSTATUS", "POBJECT_ATTRIBUTES ObjectAttributes", "PVOID FileInformation");
        sig(m, "NtQueryInformationFile", "NTSTATUS", "HANDLE FileHandle", "PIO_STATUS_BLOCK IoStatusBlock",
                "PVOID FileInformation", "ULONG Length", "ULONG FileInformationClass");
        sig(m, "NtQueryVirtualMemory", "NTSTATUS", "PVOID BaseAddress", "PVOID MemoryInformation");
        sig(m, "NtQueryVolumeInformationFile", "NTSTATUS", "HANDLE FileHandle", "PIO_STATUS_BLOCK IoStatusBlock",
                "PVOID FsInformation", "ULONG Length", "ULONG FsInformationClass");
        sig(m, "NtReadFile", "NTSTATUS", "HANDLE FileHandle", "HANDLE Event", "PVOID ApcRoutine", "PVOID ApcContext",
                "PIO_STATUS_BLOCK IoStatusBlock", "PVOID Buffer", "ULONG Length", "PLARGE_INTEGER ByteOffset");
        sig(m, "NtReadFileScatter", "NTSTATUS", "HANDLE FileHandle", "HANDLE Event", "PVOID ApcRoutine",
                "PVOID ApcContext", "PIO_STATUS_BLOCK IoStatusBlock", "PVOID SegmentArray", "ULONG Length",
                "PLARGE_INTEGER ByteOffset");
        sig(m, "NtReleaseSemaphore", "NTSTATUS", "HANDLE SemaphoreHandle", "LONG ReleaseCount", "PLONG PreviousCount");
        sig(m, "NtResumeThread", "NTSTATUS", "HANDLE ThreadHandle", "PULONG PreviousSuspendCount");
        sig(m, "NtSetEvent", "NTSTATUS", "HANDLE EventHandle", "PLONG PreviousState");
        sig(m, "NtSetInformationFile", "NTSTATUS", "HANDLE FileHandle", "PIO_STATUS_BLOCK IoStatusBlock",
                "PVOID FileInformation", "ULONG Length", "ULONG FileInformationClass");
        sig(m, "NtSuspendThread", "NTSTATUS", "HANDLE ThreadHandle", "PULONG PreviousSuspendCount");
        sig(m, "NtWaitForSingleObjectEx", "NTSTATUS", "HANDLE Handle", "CHAR WaitMode", "BOOLEAN Alertable",
                "PLARGE_INTEGER Timeout");
        sig(m, "NtWriteFile", "NTSTATUS", "HANDLE FileHandle", "HANDLE Event", "PVOID ApcRoutine", "PVOID ApcContext",
                "PIO_STATUS_BLOCK IoStatusBlock", "PVOID Buffer", "ULONG Length", "PLARGE_INTEGER ByteOffset");
        sig(m, "NtYieldExecution", "NTSTATUS");

        // Object Manager
        sig(m, "ObCreateSymbolicLink", "NTSTATUS", "PSTRING SymbolicLinkName", "PSTRING DeviceName");
        sig(m, "ObDeleteSymbolicLink", "NTSTATUS", "PSTRING SymbolicLinkName");
        sig(m, "ObDereferenceObject", "LONG", "PVOID Object");
        sig(m, "ObIsTitleObject", "BOOLEAN", "PVOID Object");
        sig(m, "ObLookupThreadByThreadId", "NTSTATUS", "ULONG ThreadId", "PKTHREAD *Thread");
        sig(m, "ObOpenObjectByPointer", "NTSTATUS", "PVOID Object", "PVOID ObjectType", "PHANDLE Handle");
        sig(m, "ObReferenceObject", "void", "PVOID Object");
        sig(m, "ObReferenceObjectByHandle", "NTSTATUS", "HANDLE Handle", "PVOID ObjectType", "PVOID *Object");

        // Rtl* Runtime Library & Critical Sections
        sig(m, "RtlCompareMemoryUlong", "ULONG", "PVOID Source", "ULONG Length", "ULONG Pattern");
        sig(m, "RtlCompareStringN", "LONG", "PCSTR String1", "ULONG String1Length", "PCSTR String2",
                "ULONG String2Length", "BOOLEAN CaseInSensitive");
        sig(m, "RtlEnterCriticalSection", "NTSTATUS", "PRTL_CRITICAL_SECTION CriticalSection");
        sig(m, "RtlFillMemoryUlong", "void", "PVOID Destination", "ULONG Length", "ULONG Pattern");
        sig(m, "RtlFreeAnsiString", "void", "PANSI_STRING AnsiString");
        sig(m, "RtlImageXexHeaderField", "PVOID", "PVOID XexHeaderBase", "ULONG ImageField");
        sig(m, "RtlInitAnsiString", "void", "PANSI_STRING DestinationString", "PCSTR SourceString");
        sig(m, "RtlInitUnicodeString", "void", "PUNICODE_STRING DestinationString", "PCWSTR SourceString");
        sig(m, "RtlInitializeCriticalSection", "NTSTATUS", "PRTL_CRITICAL_SECTION CriticalSection");
        sig(m, "RtlInitializeCriticalSectionAndSpinCount", "NTSTATUS",
                "PRTL_CRITICAL_SECTION CriticalSection", "ULONG SpinCount");
        sig(m, "RtlLeaveCriticalSection", "NTSTATUS", "PRTL_CRITICAL_SECTION CriticalSection");
        sig(m, "RtlMultiByteToUnicodeN", "NTSTATUS", "PWSTR UnicodeString", "ULONG MaxBytesInUnicodeString",
                "PULONG BytesInUnicodeString", "PCSTR MultiByteString", "ULONG BytesInMultiByteString");
        sig(m, "RtlNtStatusToDosError", "ULONG", "NTSTATUS Status");
        sigNoReturn(m, "RtlRaiseException", "void", "PVOID ExceptionRecord");
        sigVarArgs(m, "RtlSnprintf", "int", "LPSTR Buffer", "ULONG Size", "LPCSTR Format");
        sigVarArgs(m, "RtlSprintf", "int", "LPSTR Buffer", "LPCSTR Format");
        sig(m, "RtlTimeFieldsToTime", "BOOLEAN", "PVOID TimeFields", "PLARGE_INTEGER Time");
        sig(m, "RtlTimeToTimeFields", "void", "PLARGE_INTEGER Time", "PVOID TimeFields");
        sig(m, "RtlTryEnterCriticalSection", "BOOLEAN", "PRTL_CRITICAL_SECTION CriticalSection");
        sig(m, "RtlUnicodeStringToAnsiString", "NTSTATUS", "PANSI_STRING DestinationString",
                "PUNICODE_STRING SourceString", "BOOLEAN AllocateDestinationString");
        sig(m, "RtlUnicodeToMultiByteN", "NTSTATUS", "PSTR MultiByteString", "ULONG MaxBytesInMultiByteString",
                "PULONG BytesInMultiByteString", "PCWSTR UnicodeString", "ULONG BytesInUnicodeString");
        sig(m, "RtlUnwind", "void", "PVOID TargetFrame", "PVOID TargetIp", "PVOID ExceptionRecord", "PVOID ReturnValue");
        sig(m, "RtlUpcaseUnicodeChar", "WCHAR", "WCHAR SourceCharacter");
        sig(m, "RtlVsnprintf", "int", "LPSTR Buffer", "ULONG Size", "LPCSTR Format", "PVOID ArgList");

        // STFS & TLS
        sig(m, "StfsControlDevice", "NTSTATUS", "PVOID DeviceObject", "ULONG IoControlCode", "PVOID InputBuffer",
                "ULONG InputBufferLength", "PVOID OutputBuffer", "ULONG OutputBufferLength");
        sig(m, "StfsCreateDevice", "NTSTATUS", "PVOID *DeviceObject", "PVOID VolumeDescriptor",
                "PVOID BackingFile", "PVOID Parameters");
        sig(m, "TlsAlloc", "DWORD");
        sig(m, "TlsFree", "BOOL", "DWORD TlsIndex");
        sig(m, "TlsGetValue", "LPVOID", "DWORD TlsIndex");
        sig(m, "TlsSetValue", "BOOL", "DWORD TlsIndex", "LPVOID TlsValue");

        // Video Driver (Vd*)
        sig(m, "VdCallGraphicsNotificationRoutines", "void", "ULONG NotificationType", "PVOID Data");
        sig(m, "VdEnableDisableClockGating", "void", "BOOLEAN Enable");
        sig(m, "VdEnableRingBufferRPtrWriteBack", "void", "PVOID Ptr", "ULONG BlockSize");
        sig(m, "VdGetCurrentDisplayGamma", "void", "PULONG GammaType", "PVOID GammaPower");
        sig(m, "VdGetCurrentDisplayInformation", "void", "PVOID DisplayInfo");
        sig(m, "VdGetSystemCommandBuffer", "void", "PVOID *Primary", "PVOID *Secondary");
        sig(m, "VdInitializeEngines", "NTSTATUS", "PVOID Unk1", "PVOID Callback", "PVOID Unk2", "PVOID Unk3", "PVOID Unk4");
        sig(m, "VdInitializeRingBuffer", "void", "PVOID RingBuffer", "ULONG Size");
        sig(m, "VdInitializeScalerCommandBuffer", "ULONG", "ULONG a1", "ULONG a2", "ULONG a3", "ULONG a4",
                "ULONG a5", "ULONG a6", "ULONG a7", "ULONG a8", "PVOID Buffer");
        sig(m, "VdIsHSIOTrainingSucceeded", "BOOLEAN");
        sig(m, "VdPersistDisplay", "BOOLEAN", "ULONG a1", "PVOID a2");
        sig(m, "VdQueryVideoFlags", "ULONG");
        sig(m, "VdQueryVideoMode", "void", "PXVIDEO_MODE VideoMode");
        sig(m, "VdRetrainEDRAM", "BOOLEAN", "ULONG a1", "ULONG a2", "ULONG a3", "ULONG a4", "ULONG a5", "ULONG a6");
        sig(m, "VdRetrainEDRAMWorker", "void", "PVOID a1");
        sig(m, "VdSetDisplayMode", "void", "ULONG Mode", "ULONG Flags", "ULONG FrontBufferWidth",
                "ULONG FrontBufferHeight", "PVOID FrontBuffer", "PVOID Unk");
        sig(m, "VdSetGraphicsInterruptCallback", "void", "PVOID Callback", "PVOID UserData");
        sig(m, "VdSetSystemCommandBufferGpuIdentifierAddress", "void", "PVOID Address");
        sig(m, "VdShutdownEngines", "void");
        sig(m, "VdSwap", "void", "PVOID PrimaryBuffer", "PVOID SecondaryBuffer", "PVOID Unk1", "PVOID Unk2",
                "PVOID Unk3", "PULONG FrontBuffer", "PULONG Unk4", "PVOID Unk5");
        sig(m, "VdVerifyMEInitCommand", "BOOLEAN", "ULONG a1", "ULONG a2");

        // XAudio / XMA
        sig(m, "XAudioGetSpeakerConfig", "HRESULT", "PULONG SpeakerConfig");
        sig(m, "XAudioGetVoiceCategoryVolume", "HRESULT", "ULONG Category", "PVOID Volume");
        sig(m, "XAudioRegisterRenderDriverClient", "HRESULT", "PVOID Callback", "PVOID *Driver");
        sig(m, "XAudioSubmitRenderDriverFrame", "HRESULT", "PVOID Driver", "PVOID Data");
        sig(m, "XAudioUnregisterRenderDriverClient", "HRESULT", "PVOID Driver");
        sig(m, "XMACreateContext", "HRESULT", "PVOID *Context");
        sig(m, "XMAReleaseContext", "void", "PVOID Context");

        // Kernel X* Helpers & XMsg / XNotify
        sig(m, "XGetAVPack", "DWORD");
        sig(m, "XGetGameRegion", "DWORD");
        sig(m, "XGetLanguage", "DWORD");
        sig(m, "XGetLaunchData", "DWORD", "PVOID Buffer", "DWORD BufferSize");
        sig(m, "XGetLaunchDataSize", "DWORD", "LPDWORD Size");
        sig(m, "XGetVideoMode", "void", "PXVIDEO_MODE VideoMode");
        sig(m, "XMsgInProcessCall", "HRESULT", "ULONG App", "ULONG Message", "ULONG Arg1", "ULONG Arg2");
        sig(m, "XMsgStartIORequest", "HRESULT", "ULONG App", "ULONG Message", "PXOVERLAPPED Overlapped",
                "PVOID Buffer", "ULONG BufferLength");
        sig(m, "XMsgStartIORequestEx", "HRESULT", "ULONG App", "ULONG Message", "PXOVERLAPPED Overlapped",
                "PVOID Buffer", "ULONG BufferLength", "PVOID SecondaryBuffer");
        sig(m, "XNotifyGetNext", "BOOL", "HANDLE Notification", "DWORD MsgFilter", "PULONG Id", "PULONG Param");
        sig(m, "XSetLaunchData", "DWORD", "PVOID Data", "DWORD DataSize");

        // Xam* & Crypto & Xex*
        sig(m, "XamAlloc", "HRESULT", "ULONG Flags", "ULONG Size", "PVOID *Buffer");
        sig(m, "XamContentClose", "DWORD", "PCSTR RootName", "PXOVERLAPPED Overlapped");
        sig(m, "XamContentCreateEnumerator", "DWORD", "DWORD UserIndex", "ULONG DeviceID", "DWORD ContentType",
                "DWORD ContentFlags", "DWORD ItemCount", "PDWORD BufferSize", "PHANDLE EnumHandle");
        sig(m, "XamContentCreateEx", "DWORD", "DWORD UserIndex", "PCSTR RootName", "PXCONTENT_DATA ContentData",
                "DWORD ContentFlags", "PDWORD Disposition", "PDWORD LicenseMask", "ULONG FileCacheSize",
                "ULONGLONG ContentSize", "PXOVERLAPPED Overlapped");
        sig(m, "XamContentDelete", "DWORD", "DWORD UserIndex", "PXCONTENT_DATA ContentData", "PXOVERLAPPED Overlapped");
        sig(m, "XamContentGetDeviceData", "DWORD", "ULONG DeviceID", "PVOID DeviceData");
        sig(m, "XamEnableInactivityProcessing", "DWORD", "DWORD UserIndex", "BOOL Enable");
        sig(m, "XamEnumerate", "DWORD", "HANDLE EnumHandle", "DWORD Flags", "PVOID Buffer", "DWORD BufferSize",
                "PDWORD ItemsReturned", "PXOVERLAPPED Overlapped");
        sig(m, "XamFree", "void", "PVOID Buffer");
        sig(m, "XamGetExecutionId", "HRESULT", "PXEX_EXECUTION_ID *ExecutionId");
        sig(m, "XamGetSystemVersion", "DWORD");
        sig(m, "XamInputGetCapabilities", "DWORD", "DWORD UserIndex", "DWORD Flags", "PXINPUT_CAPABILITIES Capabilities");
        sig(m, "XamInputGetKeystrokeEx", "DWORD", "DWORD UserIndex", "DWORD Flags", "PXINPUT_KEYSTROKE Keystroke");
        sig(m, "XamInputGetState", "DWORD", "DWORD UserIndex", "DWORD Flags", "PXINPUT_STATE State");
        sig(m, "XamInputSetState", "DWORD", "DWORD UserIndex", "DWORD Flags", "PXINPUT_VIBRATION Vibration");
        sig(m, "XamLaunchNewImage", "void", "PCSTR ImagePath", "DWORD Flags");
        sig(m, "XamNotifyCreateListener", "HANDLE", "ULONGLONG Areas");
        sig(m, "XamResetInactivity", "void");
        sig(m, "XamSessionCreateHandle", "DWORD", "PHANDLE SessionHandle");
        sig(m, "XamSessionRefObjByHandle", "DWORD", "HANDLE SessionHandle", "PVOID *SessionObj");
        sig(m, "XamShowDeviceSelectorUI", "DWORD", "DWORD UserIndex", "DWORD ContentType", "DWORD ContentFlags",
                "ULONGLONG TotalRequested", "PULONG DeviceID", "PXOVERLAPPED Overlapped");
        sig(m, "XamShowDirtyDiscErrorUI", "DWORD", "DWORD UserIndex");
        sig(m, "XamShowGamerCardUIForXUID", "DWORD", "DWORD UserIndex", "ULONGLONG XuidPlayer");
        sig(m, "XamShowMessageBoxUI", "DWORD", "DWORD UserIndex", "PCWSTR Title", "PCWSTR Text", "DWORD ButtonCount",
                "LPCWSTR *Buttons", "DWORD FocusButton", "DWORD Flags", "PMESSAGEBOX_RESULT Result",
                "PXOVERLAPPED Overlapped");
        sig(m, "XamShowMessageBoxUIEx", "DWORD", "DWORD UserIndex", "PCWSTR Title", "PCWSTR Text", "DWORD ButtonCount",
                "LPCWSTR *Buttons", "DWORD FocusButton", "DWORD Flags", "ULONG HelpContext",
                "PMESSAGEBOX_RESULT Result", "PXOVERLAPPED Overlapped");
        sig(m, "XamShowSigninUI", "DWORD", "DWORD PaneCount", "DWORD Flags");
        sigNoReturn(m, "XamTerminateTitle", "void");
        sig(m, "XamUserCreateAchievementEnumerator", "DWORD", "DWORD TitleId", "DWORD UserIndex", "ULONGLONG Xuid",
                "DWORD DetailFlags", "DWORD StartingIndex", "DWORD Count", "PDWORD BufferSize", "PHANDLE EnumHandle");
        sig(m, "XamUserCreateStatsEnumerator", "DWORD", "DWORD TitleId", "DWORD UserIndex", "DWORD NumStats",
                "DWORD SpecCount", "PVOID Specs", "PDWORD BufferSize", "PHANDLE EnumHandle");
        sig(m, "XamUserGetName", "DWORD", "DWORD UserIndex", "LPSTR UserName", "DWORD UserNameLength");
        sig(m, "XamUserGetSigninInfo", "DWORD", "DWORD UserIndex", "DWORD Flags", "PXUSER_SIGNIN_INFO SigninInfo");
        sig(m, "XamUserGetSigninState", "ULONG", "DWORD UserIndex");
        sig(m, "XamUserGetXUID", "DWORD", "DWORD UserIndex", "DWORD Flags", "PULONGLONG Xuid");
        sig(m, "XamUserReadProfileSettings", "DWORD", "DWORD TitleId", "DWORD UserIndex", "DWORD NumSettingIds",
                "PDWORD SettingIds", "PDWORD SettingSize", "PVOID Settings", "PXOVERLAPPED Overlapped");
        sig(m, "XeCryptSha", "void", "PVOID Input1", "ULONG Input1Size", "PVOID Input2", "ULONG Input2Size",
                "PVOID Input3", "ULONG Input3Size", "PVOID Digest", "ULONG DigestSize");
        sig(m, "XexCheckExecutablePrivilege", "BOOLEAN", "ULONG Privilege");
        sig(m, "XexGetModuleHandle", "NTSTATUS", "PCSTR ModuleName", "PHANDLE ModuleHandle");
        sig(m, "XexGetProcedureAddress", "NTSTATUS", "HANDLE ModuleHandle", "ULONG Ordinal", "PVOID *ProcedureAddress");
        sig(m, "__C_specific_handler", "int", "PVOID ExceptionRecord", "PVOID EstablisherFrame",
                "PVOID ContextRecord", "PVOID DispatcherContext");

        // Standard C / CRT assembly implementations
        sigNoReturn(m, "longjmp", "void", "_JUMP_BUFFER *env", "int val");
        sig(m, "setjmp", "int", "_JUMP_BUFFER *env");
        sig(m, "_setjmp", "int", "_JUMP_BUFFER *env");
        sig(m, "memcpy", "PVOID", "PVOID dst", "LPCVOID src", "size_t size");
        sig(m, "memmove", "PVOID", "PVOID dst", "LPCVOID src", "size_t size");
        sig(m, "memset", "PVOID", "PVOID dst", "int val", "size_t size");
        sig(m, "memcmp", "int", "LPCVOID buf1", "LPCVOID buf2", "size_t size");
        sig(m, "strlen", "size_t", "LPCSTR str");
        sig(m, "strcmp", "int", "LPCSTR str1", "LPCSTR str2");
        sig(m, "strncmp", "int", "LPCSTR str1", "LPCSTR str2", "size_t maxCount");
        sig(m, "_stricmp", "int", "LPCSTR str1", "LPCSTR str2");
        sig(m, "_strnicmp", "int", "LPCSTR str1", "LPCSTR str2", "size_t maxCount");
        sig(m, "strcpy", "LPSTR", "LPSTR dst", "LPCSTR src");
        sig(m, "strncpy", "LPSTR", "LPSTR dst", "LPCSTR src", "size_t maxCount");
        sig(m, "strcat", "LPSTR", "LPSTR dst", "LPCSTR src");
        sig(m, "strncat", "LPSTR", "LPSTR dst", "LPCSTR src", "size_t maxCount");
        sig(m, "strchr", "LPSTR", "LPCSTR str", "int ch");
        sig(m, "strrchr", "LPSTR", "LPCSTR str", "int ch");
        sig(m, "strstr", "LPSTR", "LPCSTR str", "LPCSTR substr");
        sig(m, "wcslen", "size_t", "LPCWSTR str");
        sig(m, "wcscmp", "int", "LPCWSTR str1", "LPCWSTR str2");
        sig(m, "wcscpy", "LPWSTR", "LPWSTR dst", "LPCWSTR src");
        sig(m, "wcscat", "LPWSTR", "LPWSTR dst", "LPCWSTR src");
        sig(m, "_blkmov", "PVOID", "PVOID dst", "LPCVOID src", "size_t count");

        // Xbox 360 CRT FP / runtime / XMemCpy ASM helpers
        sig(m, "__u64tod", "double", "ULONGLONG val");
        sig(m, "_frnd", "double", "double x");
        sig(m, "_ctrlfp", "ULONG", "ULONG newCtrl", "ULONG mask");
        sig(m, "_statfp", "ULONG");
        sig(m, "_set_statfp", "void", "ULONG sw");
        sig(m, "_FPreset", "void");
        sig(m, "_get_fsr", "ULONG");
        sig(m, "_set_fsr", "void", "ULONG fsr");
        sig(m, "_NLG_Notify", "void", "PVOID dest", "PVOID frame", "int code");
        sig(m, "__jump_unwind", "void", "PVOID TargetFrame", "PVOID TargetIp");
        sig(m, "CopyMisalignedCachelines", "PVOID", "PVOID dst", "LPCVOID src", "size_t size");
        sig(m, "XMemCpyStreaming128_Cached_Helper", "PVOID", "PVOID dst", "LPCVOID src", "size_t size");
        sig(m, "XMemCpyStreaming128_Writecombined_Helper", "PVOID", "PVOID dst", "LPCVOID src", "size_t size");
        sig(m, "XMemCpyStreaming_Unaligned_Cached_Helper", "PVOID", "PVOID dst", "LPCVOID src", "size_t size");
        sig(m, "XMemCpyStreaming_Unaligned_Writecombined_Helper", "PVOID", "PVOID dst", "LPCVOID src", "size_t size");

        return Collections.unmodifiableMap(m);
    }

    public record Result(int stubsThunked, int signaturesApplied) {
    }

    /**
     * Converts Xbox 360 import stubs into Ghidra external thunk functions backed by
     * {@link ExternalManager} and applies known Xbox 360 kernel/XAM/CRT signatures
     * when PDB signature info is missing or only contains an untyped placeholder.
     */
    public static Result apply(Program program, TypeImporter types, TaskMonitor monitor) {
        DataTypeManager dtm = program.getDataTypeManager();
        Map<String, DataType> pdbTypes = indexDataTypes(dtm, true);
        Map<String, DataType> allTypes = indexDataTypes(dtm, false);
        Map<String, DataType> cache = new HashMap<>();

        String defaultCc = types.getDefaultCallingConventionName();
        Namespace globalNs = program.getGlobalNamespace();
        FunctionManager fm = program.getFunctionManager();
        ExternalManager extMgr = program.getExternalManager();
        List<String> importLibs = resolveImportLibraries(program);

        List<Function> funcs = new ArrayList<>();
        for (Function fn : fm.getFunctions(true)) {
            funcs.add(fn);
        }

        int thunked = 0;
        int applied = 0;
        for (Function fn : funcs) {
            if (monitor.isCancelled()) {
                break;
            }
            Integer modIdx = detectXboxImportStubModuleIndex(program, fn);
            if (modIdx != null) {
                boolean wasThunk = fn.isThunk();
                boolean origNoReturn = fn.hasNoReturn();
                Address ep = fn.getEntryPoint();
                if (!wasThunk && fn.getBody().getNumAddresses() != 16) {
                    try {
                        fn.setBody(new AddressSet(ep, ep.add(15)));
                    } catch (Exception ignored) {
                    }
                }
                String libName = (modIdx >= 0 && modIdx < importLibs.size())
                        ? importLibs.get(modIdx) : Library.UNKNOWN;
                try {
                    Function extFn = getOrCreateExternalFunction(extMgr, libName, fn.getName());
                    if (extFn != null) {
                        SigSpec spec = SIGNATURES.get(fn.getName());
                        if (spec != null && extFn.getSignatureSource() == SourceType.DEFAULT) {
                            if (applySpec(extFn, spec, origNoReturn, defaultCc, program, dtm, pdbTypes, allTypes, cache)) {
                                applied++;
                            }
                        } else if (!wasThunk && fn.getSignatureSource() != SourceType.DEFAULT
                                && extFn.getSignatureSource() == SourceType.DEFAULT) {
                            copySignature(fn, extFn, defaultCc);
                        } else if (origNoReturn && !extFn.hasNoReturn()) {
                            extFn.setNoReturn(true);
                        }

                        if (!wasThunk || fn.getThunkedFunction(false) != extFn) {
                            fn.setThunkedFunction(extFn);
                            thunked++;
                        }
                    }
                } catch (Exception ignored) {
                }
                continue;
            }

            if (fn.isThunk() || fn.getSignatureSource() != SourceType.DEFAULT) {
                continue;
            }
            Namespace ns = fn.getParentNamespace();
            if (ns != null && !ns.equals(globalNs) && !ns.isGlobal()) {
                continue;
            }
            SigSpec spec = SIGNATURES.get(fn.getName());
            if (spec == null) {
                continue;
            }
            if (applySpec(fn, spec, fn.hasNoReturn(), defaultCc, program, dtm, pdbTypes, allTypes, cache)) {
                applied++;
            }
        }
        return new Result(thunked, applied);
    }

    private static List<String> resolveImportLibraries(Program program) {
        SymbolTable symTab = program.getSymbolTable();
        Memory mem = program.getMemory();
        TreeMap<Address, String> byAddr = new TreeMap<>();
        final String prefix = "__IMPORT_DESCRIPTOR_";
        for (Symbol sym : symTab.getAllSymbols(true)) {
            String name = sym.getName();
            if (!name.startsWith(prefix)) {
                continue;
            }
            Address addr = sym.getAddress();
            MemoryBlock blk = mem.getBlock(addr);
            if (blk == null || blk.isExecute()) {
                continue;
            }
            String lib = name.substring(prefix.length());
            int at = lib.indexOf('@');
            if (at > 0) {
                lib = lib.substring(0, at);
            }
            if (!lib.isEmpty()) {
                byAddr.putIfAbsent(addr, lib);
            }
        }
        return new ArrayList<>(byAddr.values());
    }

    private static Integer detectXboxImportStubModuleIndex(Program program, Function fn) {
        Address ep = fn.getEntryPoint();
        Memory mem = program.getMemory();
        MemoryBlock blk = mem.getBlock(ep);
        if (blk == null || !blk.isExecute() || !blk.isInitialized()
                || ep.add(15).compareTo(blk.getEnd()) > 0) {
            return null;
        }
        try {
            int w0 = mem.getInt(ep);
            if ((w0 & 0xffff0000) != 0x3d600000) {
                return null;
            }
            int w1 = mem.getInt(ep.add(4));
            if ((w1 & 0xffff0000) != 0x816b0000) {
                return null;
            }
            int w2 = mem.getInt(ep.add(8));
            int w3 = mem.getInt(ep.add(12));
            if (w2 != 0x7d6903a6 || w3 != 0x4e800420) {
                return null;
            }
            long iatOff = ((((long) (short) (w0 & 0xffff)) << 16) + (short) (w1 & 0xffff)) & 0xffffffffL;
            Address iatAddr = ep.getNewAddress(iatOff);
            MemoryBlock iatBlk = mem.getBlock(iatAddr);
            if (iatBlk == null || iatBlk.isExecute() || !iatBlk.isInitialized()
                    || iatAddr.add(3).compareTo(iatBlk.getEnd()) > 0) {
                return null;
            }
            int ordWord = mem.getInt(iatAddr);
            return (ordWord >>> 16) & 0xffff;
        } catch (Exception e) {
            return null;
        }
    }

    private static Function getOrCreateExternalFunction(
            ExternalManager extMgr, String libName, String fnName)
            throws InvalidInputException, DuplicateNameException {
        Set<ExternalLocation> existing = extMgr.getExternalLocations(libName, fnName);
        if (existing != null) {
            for (ExternalLocation loc : existing) {
                Function f = loc.getFunction();
                if (f == null) {
                    f = loc.createFunction();
                }
                if (f != null) {
                    return f;
                }
            }
        }
        ExternalLocation created = extMgr.addExtFunction(libName, fnName, null, SourceType.IMPORTED);
        if (created == null) {
            return null;
        }
        Function fn = created.getFunction();
        return fn != null ? fn : created.createFunction();
    }

    private static boolean applySpec(
            Function targetFn,
            SigSpec spec,
            boolean preserveNoReturn,
            String defaultCc,
            Program program,
            DataTypeManager dtm,
            Map<String, DataType> pdbTypes,
            Map<String, DataType> allTypes,
            Map<String, DataType> cache) {
        DataType retType = resolveType(spec.returnType, dtm, pdbTypes, allTypes, cache);
        List<Variable> params = new ArrayList<>(spec.paramSpecs.length);
        try {
            for (String pSpec : spec.paramSpecs) {
                int space = pSpec.lastIndexOf(' ');
                if (space <= 0) {
                    continue;
                }
                String pTypeName = pSpec.substring(0, space).trim();
                String pName = pSpec.substring(space + 1).trim();
                if (pName.startsWith("*")) {
                    pTypeName = pTypeName + " *";
                    pName = pName.substring(1).trim();
                }
                DataType pType = resolveType(pTypeName, dtm, pdbTypes, allTypes, cache);
                params.add(new ParameterImpl(pName, pType, program, SourceType.IMPORTED));
            }

            ReturnParameterImpl retParam = new ReturnParameterImpl(retType, program);
            targetFn.updateFunction(defaultCc, retParam, params,
                    FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.IMPORTED);
            if (spec.varArgs && !targetFn.hasVarArgs()) {
                targetFn.setVarArgs(true);
            }
            if ((spec.noReturn || preserveNoReturn) && !targetFn.hasNoReturn()) {
                targetFn.setNoReturn(true);
            }
            return true;
        } catch (InvalidInputException | DuplicateNameException e) {
            return false;
        }
    }

    private static void copySignature(Function src, Function dst, String defaultCc) {
        try {
            String cc = src.getCallingConventionName();
            if (cc == null || cc.isEmpty() || "unknown".equals(cc)) {
                cc = defaultCc;
            }
            Program prog = dst.getProgram();
            ReturnParameterImpl retParam = new ReturnParameterImpl(src.getReturnType(), prog);
            List<Variable> params = new ArrayList<>();
            for (Parameter p : src.getParameters()) {
                if (p.isAutoParameter()) {
                    continue;
                }
                params.add(new ParameterImpl(p.getName(), p.getDataType(), prog, SourceType.IMPORTED));
            }
            dst.updateFunction(cc, retParam, params,
                    FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.IMPORTED);
            if (src.hasVarArgs() && !dst.hasVarArgs()) {
                dst.setVarArgs(true);
            }
            if (src.hasNoReturn() && !dst.hasNoReturn()) {
                dst.setNoReturn(true);
            }
        } catch (InvalidInputException | DuplicateNameException ignored) {
        }
    }

    private static Map<String, DataType> indexDataTypes(DataTypeManager dtm, boolean pdbOnly) {
        Map<String, DataType> map = new HashMap<>();
        Iterator<DataType> it = dtm.getAllDataTypes();
        while (it.hasNext()) {
            DataType dt = it.next();
            String path = dt.getCategoryPath().getPath();
            boolean inPdb = path.equals("/PDB") || path.startsWith("/PDB/");
            if (pdbOnly != inPdb) {
                continue;
            }
            // Prefer top-level /PDB entry if duplicate names exist in subpaths
            if (pdbOnly && path.equals("/PDB")) {
                map.put(dt.getName(), dt);
            } else {
                map.putIfAbsent(dt.getName(), dt);
            }
        }
        return map;
    }

    private static DataType resolveType(
            String rawName,
            DataTypeManager dtm,
            Map<String, DataType> pdbTypes,
            Map<String, DataType> allTypes,
            Map<String, DataType> cache) {
        String name = rawName.trim();
        DataType cached = cache.get(name);
        if (cached != null) {
            return cached;
        }

        DataType resolved = resolveTypeUncached(name, dtm, pdbTypes, allTypes, cache);
        cache.put(name, resolved);
        return resolved;
    }

    private static DataType resolveTypeUncached(
            String name,
            DataTypeManager dtm,
            Map<String, DataType> pdbTypes,
            Map<String, DataType> allTypes,
            Map<String, DataType> cache) {
        if (name.endsWith("*")) {
            String baseName = name.substring(0, name.length() - 1).trim();
            DataType base = resolveKnownType(baseName, dtm, pdbTypes, allTypes, cache);
            return new PointerDataType(base != null ? base : VoidDataType.dataType, dtm);
        }

        DataType known = resolveKnownType(name, dtm, pdbTypes, allTypes, cache);
        return known != null ? known : new PointerDataType(VoidDataType.dataType, dtm);
    }

    private static DataType resolveKnownType(
            String name,
            DataTypeManager dtm,
            Map<String, DataType> pdbTypes,
            Map<String, DataType> allTypes,
            Map<String, DataType> cache) {
        if (name.endsWith("*")) {
            String baseName = name.substring(0, name.length() - 1).trim();
            DataType base = resolveKnownType(baseName, dtm, pdbTypes, allTypes, cache);
            return new PointerDataType(base != null ? base : VoidDataType.dataType, dtm);
        }

        DataType dt = pdbTypes.get(name);
        if (dt != null) {
            return dt;
        }
        dt = allTypes.get(name);
        if (dt != null) {
            return dt;
        }

        DataType primitive = resolveBuiltinPrimitive(name, dtm);
        if (primitive != null) {
            return primitive;
        }

        if (name.startsWith("LP") && name.length() > 2) {
            String suffix = name.substring(2);
            if (suffix.startsWith("C") && suffix.length() > 1) {
                suffix = suffix.substring(1);
            }
            DataType target = resolvePointerTarget(suffix, dtm, pdbTypes, allTypes, cache);
            if (target != null) {
                return new PointerDataType(target, dtm);
            }
        } else if (name.startsWith("P") && name.length() > 1) {
            String suffix = name.substring(1);
            if (suffix.startsWith("C") && suffix.length() > 1) {
                suffix = suffix.substring(1);
            }
            DataType target = resolvePointerTarget(suffix, dtm, pdbTypes, allTypes, cache);
            if (target != null) {
                return new PointerDataType(target, dtm);
            }
        }

        return null;
    }

    private static DataType resolvePointerTarget(
            String suffix,
            DataTypeManager dtm,
            Map<String, DataType> pdbTypes,
            Map<String, DataType> allTypes,
            Map<String, DataType> cache) {
        if (suffix.equals("STR")) {
            return CharDataType.dataType;
        }
        if (suffix.equals("WSTR")) {
            return WideCharDataType.dataType;
        }
        if (suffix.equals("VOID")) {
            return VoidDataType.dataType;
        }
        DataType dt = pdbTypes.get(suffix);
        if (dt != null) {
            return dt;
        }
        dt = allTypes.get(suffix);
        if (dt != null) {
            return dt;
        }
        return resolveBuiltinPrimitive(suffix, dtm);
    }

    private static DataType resolveBuiltinPrimitive(String name, DataTypeManager dtm) {
        switch (name) {
            case "void":
            case "VOID":
                return VoidDataType.dataType;
            case "bool":
                return BooleanDataType.dataType;
            case "BOOLEAN":
            case "BYTE":
            case "UCHAR":
                return UnsignedCharDataType.dataType;
            case "CHAR":
                return CharDataType.dataType;
            case "WCHAR":
                return WideCharDataType.dataType;
            case "SHORT":
                return SignedWordDataType.dataType;
            case "USHORT":
            case "WORD":
                return UnsignedShortDataType.dataType;
            case "int":
            case "INT":
            case "BOOL":
                return IntegerDataType.dataType;
            case "LONG":
            case "NTSTATUS":
            case "HRESULT":
                return SignedDWordDataType.dataType;
            case "ULONG":
            case "DWORD":
            case "UINT":
            case "size_t":
                return UnsignedIntegerDataType.dataType;
            case "float":
                return FloatDataType.dataType;
            case "double":
                return DoubleDataType.dataType;
            case "LONGLONG":
                return SignedQWordDataType.dataType;
            case "ULONGLONG":
                return UnsignedLongLongDataType.dataType;
            case "PVOID":
            case "LPVOID":
            case "LPCVOID":
            case "HANDLE":
            case "PKSTART_ROUTINE":
                return new PointerDataType(VoidDataType.dataType, dtm);
            default:
                return null;
        }
    }
}
