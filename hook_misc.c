/*
Cuckoo Sandbox - Automated Malware Analysis
Copyright (C) 2010-2015 Cuckoo Sandbox Developers, Optiv, Inc. (brad.spengler@optiv.com)

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#include <stdio.h>
#include "ntapi.h"
#include "hooking.h"
#include "log.h"
#include "pipe.h"
#include "misc.h"
#include "hook_file.h"
#include "hook_sleep.h"
#include "config.h"
#include "ignore.h"
#include "powerbase.h"
#include "CAPE\CAPE.h"
#include "CAPE\Injection.h"
#include "CAPE\Debugger.h"
#include "CAPE\YaraHarness.h"

#define STATUS_BAD_COMPRESSION_BUFFER ((NTSTATUS)0xC0000242L)

extern char *our_process_name;
extern void ProcessMessage(DWORD ProcessId, DWORD ThreadId);
extern const char* GetLanguageName(LANGID langID);

extern BOOL TraceRunning;

extern BOOL Trace(struct _EXCEPTION_POINTERS* ExceptionInfo);

LPTOP_LEVEL_EXCEPTION_FILTER TopLevelExceptionFilter;
DWORD ExportAddress;

HOOKDEF(HHOOK, WINAPI, SetWindowsHookExA,
	__in  int idHook,
	__in  HOOKPROC lpfn,
	__in  HINSTANCE hMod,
	__in  DWORD dwThreadId
) {

	HHOOK ret;

	if (hMod && lpfn && dwThreadId) {
		DWORD pid = get_pid_by_tid(dwThreadId);
		if (pid != GetCurrentProcessId())
			ProcessMessage(pid, 0);
	}

	ret = Old_SetWindowsHookExA(idHook, lpfn, hMod, dwThreadId);
	LOQ_nonnull("system", "ippi", "HookIdentifier", idHook, "ProcedureAddress", lpfn,
		"ModuleAddress", hMod, "ThreadId", dwThreadId);
	return ret;
}

HOOKDEF(HHOOK, WINAPI, SetWindowsHookExW,
	__in  int idHook,
	__in  HOOKPROC lpfn,
	__in  HINSTANCE hMod,
	__in  DWORD dwThreadId
) {

	HHOOK ret;

	if (hMod && lpfn && dwThreadId) {
		DWORD pid = get_pid_by_tid(dwThreadId);
		if (pid != GetCurrentProcessId())
			ProcessMessage(pid, 0);
	}

	ret = Old_SetWindowsHookExW(idHook, lpfn, hMod, dwThreadId);
	LOQ_nonnull("system", "ippi", "HookIdentifier", idHook, "ProcedureAddress", lpfn,
		"ModuleAddress", hMod, "ThreadId", dwThreadId);
	return ret;
}

HOOKDEF(BOOL, WINAPI, UnhookWindowsHookEx,
	__in  HHOOK hhk
) {

	BOOL ret = Old_UnhookWindowsHookEx(hhk);
	LOQ_bool("hooking", "p", "HookHandle", hhk);
	return ret;
}

HOOKDEF(LPTOP_LEVEL_EXCEPTION_FILTER, WINAPI, SetUnhandledExceptionFilter,
	_In_  LPTOP_LEVEL_EXCEPTION_FILTER lpTopLevelExceptionFilter
) {
	BOOL ret = 1;
	LPTOP_LEVEL_EXCEPTION_FILTER res;

	if (g_config.debug)
		res = NULL;
	else {
		res = Old_SetUnhandledExceptionFilter(lpTopLevelExceptionFilter);
		TopLevelExceptionFilter = lpTopLevelExceptionFilter;
	}

	LOQ_bool("hooking", "p", "ExceptionFilter", lpTopLevelExceptionFilter);
	return res;
}

#define ALLOW_UNHANDLED_EXCEPTIONS 1

HOOKDEF(LONG, WINAPI, UnhandledExceptionFilter,
	__in PEXCEPTION_POINTERS ExceptionInfo
) {
	LONG ret;
	if (ALLOW_UNHANDLED_EXCEPTIONS)
		ret = Old_UnhandledExceptionFilter(ExceptionInfo);
	else
		ret = EXCEPTION_EXECUTE_HANDLER;
	if (ExceptionInfo && !ExceptionInfo->ExceptionRecord->NumberParameters && (ExceptionInfo->ExceptionRecord->ExceptionCode >= 0x80000000 || g_config.log_exceptions > 1))
		LOQ_zero("process", "ppp", "ExceptionCode", ExceptionInfo->ExceptionRecord->ExceptionCode, "ExceptionAddress", ExceptionInfo->ExceptionRecord->ExceptionAddress, "ExceptionFlags", ExceptionInfo->ExceptionRecord->ExceptionFlags);
	else if (ExceptionInfo->ExceptionRecord->NumberParameters == 1 && (ExceptionInfo->ExceptionRecord->ExceptionCode >= 0x80000000 || g_config.log_exceptions > 1))
		LOQ_zero("process", "pppp", "ExceptionCode", ExceptionInfo->ExceptionRecord->ExceptionCode, "ExceptionAddress", ExceptionInfo->ExceptionRecord->ExceptionAddress, "ExceptionFlags", ExceptionInfo->ExceptionRecord->ExceptionFlags, "ExceptionInformation", ExceptionInfo->ExceptionRecord->ExceptionInformation[0]);
	else if (ExceptionInfo->ExceptionRecord->NumberParameters == 2 && (ExceptionInfo->ExceptionRecord->ExceptionCode >= 0x80000000 || g_config.log_exceptions > 1))
		LOQ_zero("process", "ppppp", "ExceptionCode", ExceptionInfo->ExceptionRecord->ExceptionCode, "ExceptionAddress", ExceptionInfo->ExceptionRecord->ExceptionAddress, "ExceptionFlags", ExceptionInfo->ExceptionRecord->ExceptionFlags, "ExceptionInformation[0]", ExceptionInfo->ExceptionRecord->ExceptionInformation[0], "ExceptionInformation[1]", ExceptionInfo->ExceptionRecord->ExceptionInformation[1]);
	return ret;
}

PVECTORED_EXCEPTION_HANDLER SampleVectoredHandler;

LONG WINAPI New_VectoredExceptionFilter(struct _EXCEPTION_POINTERS* ExceptionInfo)
{
	LONG ret = 0;
	if ((ULONG_PTR)ExceptionInfo->ExceptionRecord->ExceptionAddress >= g_our_dll_base && (ULONG_PTR)ExceptionInfo->ExceptionRecord->ExceptionAddress < (g_our_dll_base + g_our_dll_size))
		return EXCEPTION_CONTINUE_SEARCH;
	else
	{
#ifdef _WIN64
		PVOID CIP = (PVOID)ExceptionInfo->ContextRecord->Rip;
#else
		PVOID CIP = (PVOID)ExceptionInfo->ContextRecord->Eip;
#endif
		ret = SampleVectoredHandler(ExceptionInfo);
#ifdef _WIN64
		PVOID NewCIP = (PVOID)ExceptionInfo->ContextRecord->Rip;
#else
		PVOID NewCIP = (PVOID)ExceptionInfo->ContextRecord->Eip;
#endif
		if (ret == EXCEPTION_CONTINUE_EXECUTION) {
			char disassembly[256] = {0};
			disassemble(CIP, disassembly, sizeof(disassembly));
			if (g_config.log_vexcept && NewCIP != CIP)
				LOQ_void("system", "pppipppps", "ExceptionCode", ExceptionInfo->ExceptionRecord->ExceptionCode, "ExceptionAddress", ExceptionInfo->ExceptionRecord->ExceptionAddress, "ExceptionFlags", ExceptionInfo->ExceptionRecord->ExceptionFlags, "NumberParameters", ExceptionInfo->ExceptionRecord->NumberParameters, "ExceptionInformation[0]", ExceptionInfo->ExceptionRecord->ExceptionInformation[0], "ExceptionInformation[1]", ExceptionInfo->ExceptionRecord->ExceptionInformation[1], "PreviousIP", CIP, "NewIP", NewCIP, "Instruction", disassembly);
			else if (g_config.log_vexcept)
				LOQ_void("system", "pppipps", "ExceptionCode", ExceptionInfo->ExceptionRecord->ExceptionCode, "ExceptionAddress", ExceptionInfo->ExceptionRecord->ExceptionAddress, "ExceptionFlags", ExceptionInfo->ExceptionRecord->ExceptionFlags, "NumberParameters", ExceptionInfo->ExceptionRecord->NumberParameters, "ExceptionInformation[0]", ExceptionInfo->ExceptionRecord->ExceptionInformation[0], "ExceptionInformation[1]", ExceptionInfo->ExceptionRecord->ExceptionInformation, "Instruction", disassembly);
			if (TraceRunning)
				SetSingleStepMode(ExceptionInfo->ContextRecord, Trace);
		}
		return ret;
	}
}

HOOKDEF(PVOID, WINAPI, RtlAddVectoredExceptionHandler,
	__in	ULONG First,
	__out   PVECTORED_EXCEPTION_HANDLER Handler
) {
	PVOID ret = 0;

	if (!SampleVectoredHandler) {
		SampleVectoredHandler = Handler;
		ret = Old_RtlAddVectoredExceptionHandler(First, New_VectoredExceptionFilter);
	}
	else
		ret = Old_RtlAddVectoredExceptionHandler(First, Handler);

	LOQ_nonnull("hooking", "ip", "First", First, "Handler", Handler);

	return ret;
}

HOOKDEF(ULONG, WINAPI, RtlRemoveVectoredExceptionHandler,
	__in	PVOID Handle
) {
	ULONG ret = 0;

	ret = Old_RtlRemoveVectoredExceptionHandler(Handle);

	LOQ_bool("hooking", "p", "Handle", Handle);

	return ret;
}

HOOKDEF(UINT, WINAPI, SetErrorMode,
	_In_ UINT uMode
) {
	UINT ret = 0;

	if (!g_config.debug)
	ret = Old_SetErrorMode(uMode);

	//LOQ_void("system", "h", "Mode", uMode);
	disable_tail_call_optimization();
	return ret;
}

// Called with the loader lock held
HOOKDEF(NTSTATUS, WINAPI, LdrGetDllHandle,
	__in_opt	PWORD pwPath,
	__in_opt	PVOID Unused,
	__in		PUNICODE_STRING ModuleFileName,
	__out	   PHANDLE pHModule
) {
	NTSTATUS ret = Old_LdrGetDllHandle(pwPath, Unused, ModuleFileName, pHModule);
	LOQ_ntstatus("system", "oP", "FileName", ModuleFileName, "ModuleHandle", pHModule);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, LdrGetDllHandleEx,
    __in ULONG Flags,
    __in_opt PWSTR DllPath,
    __in PULONG DllCharacteristics,
    __in PUNICODE_STRING DllName,
    __out_opt PVOID *DllHandle
) {
	NTSTATUS ret = Old_LdrGetDllHandleEx(Flags, DllPath, DllCharacteristics, DllName, DllHandle);
	if (DllHandle)
		LOQ_ntstatus("system", "oP", "DllName", DllName, "DllHandle", DllHandle);
	else
		LOQ_ntstatus("system", "o", "DllName", DllName);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, LdrGetProcedureAddress,
	__in		HMODULE ModuleHandle,
	__in_opt	PANSI_STRING FunctionName,
	__in_opt	WORD Ordinal,
	__out	   PVOID *FunctionAddress
) {
	NTSTATUS ret = Old_LdrGetProcedureAddress(ModuleHandle, FunctionName, Ordinal, FunctionAddress);

	if (FunctionName != NULL && FunctionName->Length == 13 && FunctionName->Buffer != NULL &&
		(!strncmp(FunctionName->Buffer, "EncodePointer", 13) || !strncmp(FunctionName->Buffer, "DecodePointer", 13)))
		return ret;

	if (ExportAddress && Ordinal == 1 && path_is_system(our_process_path_w) && !_stricmp(our_process_name, "rundll32.exe")) {
		*FunctionAddress = (PVOID)((PBYTE)ModuleHandle + ExportAddress);
		DebugOutput("LdrGetProcedureAddress: Patched export address to 0x%p", *FunctionAddress);
		ret = 0;
	}

	LOQ_ntstatus("system", "opSiP", "ModuleName", get_basename_of_module(ModuleHandle), "ModuleHandle", ModuleHandle,
		"FunctionName", FunctionName != NULL ? FunctionName->Length : 0, FunctionName != NULL ? FunctionName->Buffer : NULL,
		"Ordinal", Ordinal, "FunctionAddress", FunctionAddress);

	if (hook_info()->main_caller_retaddr && g_config.first_process && FunctionName != NULL && (ret == 0xc000007a || ret == 0xc0000139) && FunctionName->Length == 7 &&
		!strncmp(FunctionName->Buffer, "DllMain", 7) && wcsicmp(our_process_path_w, g_config.file_of_interest)) {
		log_flush();
		ExitThread(0);
	}

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, LdrGetProcedureAddressForCaller,
	__in		HMODULE ModuleHandle,
	__in_opt	PANSI_STRING FunctionName,
	__in_opt	WORD Ordinal,
	__out		PVOID *FunctionAddress,
	__in		BOOL bValue,
	__in		PVOID *CallbackAddress
) {
	NTSTATUS ret = Old_LdrGetProcedureAddressForCaller(ModuleHandle, FunctionName, Ordinal, FunctionAddress, bValue, CallbackAddress);

	if (FunctionName != NULL && FunctionName->Length == 13 && FunctionName->Buffer != NULL &&
		(!strncmp(FunctionName->Buffer, "EncodePointer", 13) || !strncmp(FunctionName->Buffer, "DecodePointer", 13)))
		return ret;

	if (ExportAddress && Ordinal == 1 && path_is_system(our_process_path_w) && !_stricmp(our_process_name, "rundll32.exe")) {
		*FunctionAddress = (PVOID)((PBYTE)ModuleHandle + ExportAddress);
		DebugOutput("LdrGetProcedureAddress: Patched export address to 0x%p", *FunctionAddress);
		ret = 0;
	}

	LOQ_ntstatus("system", "opSiP", "ModuleName", get_basename_of_module(ModuleHandle), "ModuleHandle", ModuleHandle,
		"FunctionName", FunctionName != NULL ? FunctionName->Length : 0, FunctionName != NULL ? FunctionName->Buffer : NULL,
		"Ordinal", Ordinal, "FunctionAddress", FunctionAddress);

	if (hook_info()->main_caller_retaddr && g_config.first_process && FunctionName != NULL && (ret == 0xc000007a || ret == 0xc0000139) && FunctionName->Length == 7 &&
		!strncmp(FunctionName->Buffer, "DllMain", 7) && wcsicmp(our_process_path_w, g_config.file_of_interest)) {
		log_flush();
		ExitThread(0);
	}

	return ret;
}

HOOKDEF(BOOL, WINAPI, DeviceIoControl,
	__in		 HANDLE hDevice,
	__in		 DWORD dwIoControlCode,
	__in_opt	 LPVOID lpInBuffer,
	__in		 DWORD nInBufferSize,
	__out_opt	LPVOID lpOutBuffer,
	__in		 DWORD nOutBufferSize,
	__out_opt	LPDWORD lpBytesReturned,
	__inout_opt  LPOVERLAPPED lpOverlapped
) {
	BOOL ret;
	ENSURE_DWORD(lpBytesReturned);

	ret = Old_DeviceIoControl(hDevice, dwIoControlCode, lpInBuffer,
		nInBufferSize, lpOutBuffer, nOutBufferSize, lpBytesReturned,
		lpOverlapped);
	LOQ_bool("device", "phbb", "DeviceHandle", hDevice, "IoControlCode", dwIoControlCode,
		"InBuffer", nInBufferSize, lpInBuffer,
		"OutBuffer", *lpBytesReturned, lpOutBuffer);

	if (!g_config.no_stealth && ret && lpOutBuffer)
		perform_device_fakery(lpOutBuffer, *lpBytesReturned, dwIoControlCode);

	return ret;
}

HOOKDEF_NOTAIL(WINAPI, NtShutdownSystem,
	__in  UINT Action
) {
	DWORD ret = 0;
	LOQ_zero("system", "i", "Action", Action);
	pipe("SHUTDOWN:");
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, NtSetSystemPowerState,
	__in  UINT SystemAction,
	__in  UINT MinSystemState,
	__in  UINT Flags
) {
	DWORD ret = 0;
	LOQ_zero("system", "iih", "SystemAction", SystemAction, "MinSystemState", MinSystemState, "Flags", Flags);
	pipe("SHUTDOWN:");
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, ExitWindowsEx,
	__in  UINT uFlags,
	__in  DWORD dwReason
) {
	DWORD ret = 0;
	LOQ_zero("system", "hi", "Flags", uFlags, "Reason", dwReason);
	pipe("SHUTDOWN:");
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, InitiateShutdownW,
	_In_opt_ LPWSTR lpMachineName,
	_In_opt_ LPWSTR lpMessage,
	_In_	 DWORD  dwGracePeriod,
	_In_	 DWORD  dwShutdownFlags,
	_In_	 DWORD  dwReason
) {
	DWORD ret = 0;
	LOQ_zero("system", "uuihh", "MachineName", lpMachineName, "Message", lpMessage, "GracePeriod", dwGracePeriod, "ShutdownFlags", dwShutdownFlags, "Reason", dwReason);
	pipe("SHUTDOWN:");
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, InitiateSystemShutdownW,
	_In_opt_ LPWSTR lpMachineName,
	_In_opt_ LPWSTR lpMessage,
	_In_	 DWORD  dwTimeout,
	_In_	 BOOL	bForceAppsClosed,
	_In_	 BOOL	bRebootAfterShutdown
) {
	DWORD ret = 0;
	LOQ_zero("system", "uuiii", "MachineName", lpMachineName, "Message", lpMessage, "Timeout", dwTimeout, "ForceAppsClosed", bForceAppsClosed, "RebootAfterShutdown", bRebootAfterShutdown);
	pipe("SHUTDOWN:");
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, NtRaiseHardError,
	IN NTSTATUS 	ErrorStatus,
	IN ULONG 	NumberOfParameters,
	IN ULONG 	UnicodeStringParameterMask,
	IN PULONG_PTR 	Parameters,
	IN ULONG 	ValidResponseOptions,
	OUT PULONG 	Response
) {
	DWORD ret = 0;
	LOQ_zero("system", "hi", "ErrorStatus", ErrorStatus, "ResponseOptions", ValidResponseOptions);

	if (ValidResponseOptions == OptionShutdownSystem)
		pipe("SHUTDOWN:");

	return ret;
}

HOOKDEF_NOTAIL(WINAPI, InitiateSystemShutdownExW,
	_In_opt_ LPWSTR lpMachineName,
	_In_opt_ LPWSTR lpMessage,
	_In_	 DWORD  dwTimeout,
	_In_	 BOOL	bForceAppsClosed,
	_In_	 BOOL	bRebootAfterShutdown,
	_In_	 DWORD	dwReason
) {
	DWORD ret = 0;
	LOQ_zero("system", "uuiiih", "MachineName", lpMachineName, "Message", lpMessage, "Timeout", dwTimeout, "ForceAppsClosed", bForceAppsClosed, "RebootAfterShutdown", bRebootAfterShutdown, "Reason", dwReason);
	pipe("SHUTDOWN:");
	return ret;
}

static int num_isdebuggerpresent;

HOOKDEF(BOOL, WINAPI, IsDebuggerPresent,
	void
) {

	BOOL ret = Old_IsDebuggerPresent();
	num_isdebuggerpresent++;
	if (num_isdebuggerpresent < 20)
		LOQ_bool("system", "");
	else if (num_isdebuggerpresent == 20)
		LOQ_bool("system", "s", "Status", "Log limit reached");
#ifndef _WIN64
	else if (num_isdebuggerpresent == 1000) {
		lasterror_t lasterror;

		get_lasterrors(&lasterror);
		__try {
			hook_info_t *hookinfo = hook_info();
			PUCHAR p = (PUCHAR)hookinfo->main_caller_retaddr - 6;
			if (p[0] == 0xff && p[1] == 0x15 && p[6] == 0x49) {
				DWORD oldprot;
				VirtualProtect(p, 6, PAGE_EXECUTE_READWRITE, &oldprot);
				memcpy(p, "\x31\xc0\x31\xc9\x41\x90", 6);
				VirtualProtect(p, 6, oldprot, &oldprot);
			}
		}
		__except (EXCEPTION_EXECUTE_HANDLER) {
			;
		}
		set_lasterrors(&lasterror);
	}
#endif

	return ret;
}

HOOKDEF(BOOL, WINAPI, LookupPrivilegeValueW,
	__in_opt  LPWSTR lpSystemName,
	__in	  LPWSTR lpName,
	__out	 PLUID lpLuid
) {

	BOOL ret = Old_LookupPrivilegeValueW(lpSystemName, lpName, lpLuid);
	LOQ_bool("system", "uu", "SystemName", lpSystemName, "PrivilegeName", lpName);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtClose,
	__in	HANDLE Handle
) {
	NTSTATUS ret;
	if (Handle == g_log_handle) {
		ret = STATUS_INVALID_HANDLE;
		LOQ_ntstatus("system", "ps", "Handle", Handle, "Alert", "Tried to close Cuckoo's log handle");
		return ret;
	}
	ret = Old_NtClose(Handle);
	LOQ_ntstatus("system", "p", "Handle", Handle);
	if(NT_SUCCESS(ret)) {
		remove_file_from_log_tracking(Handle);
		DumpSectionViewsForHandle(Handle);
		file_close(Handle);
	}
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtDuplicateObject,
	__in	   HANDLE SourceProcessHandle,
	__in	   HANDLE SourceHandle,
	__in_opt   HANDLE TargetProcessHandle,
	__out_opt  PHANDLE TargetHandle,
	__in	   ACCESS_MASK DesiredAccess,
	__in	   ULONG HandleAttributes,
	__in	   ULONG Options
	) {
	NTSTATUS ret = Old_NtDuplicateObject(SourceProcessHandle, SourceHandle, TargetProcessHandle,
		TargetHandle, DesiredAccess, HandleAttributes, Options);
	if (TargetHandle)
		LOQ_ntstatus("system", "pppPh", "SourceProcessHandle", SourceProcessHandle, "SourceHandle", SourceHandle, "TargetProcessHandle", TargetProcessHandle, "TargetHandle", TargetHandle, "Options", Options);
	else
		LOQ_ntstatus("system", "pph", "SourceProcessHandle", SourceProcessHandle, "SourceHandle", SourceHandle, "Options", Options);

	if (NT_SUCCESS(ret)) {
		if (TargetProcessHandle == NtCurrentProcess() && TargetHandle) {
			handle_duplicate(SourceHandle, *TargetHandle);
			handle_duplicate(SourceHandle, *TargetHandle);
		}
		if (SourceProcessHandle == NtCurrentProcess() && (Options & DUPLICATE_CLOSE_SOURCE)) {
			remove_file_from_log_tracking(SourceHandle);
			file_close(SourceHandle);
		}
	}
	return ret;
}

HOOKDEF(BOOL, WINAPI, SaferIdentifyLevel,
	_In_	   DWORD				  dwNumProperties,
	_In_opt_   PVOID				  pCodeProperties,
	_Out_	  PVOID				  pLevelHandle,
	_Reserved_ LPVOID				 lpReserved
) {
	BOOL ret;
	ret = Old_SaferIdentifyLevel(dwNumProperties, pCodeProperties, pLevelHandle, lpReserved);
	LOQ_bool("misc", "");
	return ret;
}


HOOKDEF(NTSTATUS, WINAPI, NtMakeTemporaryObject,
	__in	 HANDLE ObjectHandle
	) {
	NTSTATUS ret = Old_NtMakeTemporaryObject(ObjectHandle);
	LOQ_ntstatus("system", "p", "ObjectHandle", ObjectHandle);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtMakePermanentObject,
	__in	 HANDLE ObjectHandle
	) {
	NTSTATUS ret = Old_NtMakePermanentObject(ObjectHandle);
	LOQ_ntstatus("system", "p", "ObjectHandle", ObjectHandle);
	return ret;
}

HOOKDEF(BOOL, WINAPI, WriteConsoleA,
	_In_		HANDLE hConsoleOutput,
	_In_		const VOID *lpBuffer,
	_In_		DWORD nNumberOfCharsToWrite,
	_Out_	   LPDWORD lpNumberOfCharsWritten,
	_Reserved_  LPVOID lpReseverd
) {
	BOOL ret = Old_WriteConsoleA(hConsoleOutput, lpBuffer,
		nNumberOfCharsToWrite, lpNumberOfCharsWritten, lpReseverd);
	LOQ_bool("system", "pS", "ConsoleHandle", hConsoleOutput,
		"Buffer", nNumberOfCharsToWrite, lpBuffer);
	return ret;
}

HOOKDEF(BOOL, WINAPI, WriteConsoleW,
	_In_		HANDLE hConsoleOutput,
	_In_		const VOID *lpBuffer,
	_In_		DWORD nNumberOfCharsToWrite,
	_Out_	   LPDWORD lpNumberOfCharsWritten,
	_Reserved_  LPVOID lpReseverd
) {
	BOOL ret = Old_WriteConsoleW(hConsoleOutput, lpBuffer,
		nNumberOfCharsToWrite, lpNumberOfCharsWritten, lpReseverd);
	LOQ_bool("system", "pU", "ConsoleHandle", hConsoleOutput,
		"Buffer", nNumberOfCharsToWrite, lpBuffer);
	return ret;
}

HOOKDEF(int, WINAPI, GetSystemMetrics,
	_In_  int nIndex
) {
	int ret = Old_GetSystemMetrics(nIndex);

	if (nIndex == SM_CXSCREEN || nIndex == SM_CXVIRTUALSCREEN || nIndex == SM_CYSCREEN ||
		nIndex == SM_CYVIRTUALSCREEN || nIndex == SM_REMOTECONTROL || nIndex == SM_REMOTESESSION ||
		nIndex == SM_SHUTTINGDOWN || nIndex == SM_SWAPBUTTON)
		LOQ_nonzero("misc", "i", "SystemMetricIndex", nIndex);
	return ret;
}

typedef int (WINAPI * __GetSystemMetrics)(__in int nIndex);

__GetSystemMetrics _GetSystemMetrics;

DWORD WINAPI our_GetSystemMetrics(
	__in int nIndex
) {
	if (!_GetSystemMetrics) {
		_GetSystemMetrics = (__GetSystemMetrics)GetProcAddress(LoadLibraryA("user32"), "GetSystemMetrics");
	}
	return _GetSystemMetrics(nIndex);
}

static LARGE_INTEGER last_skipped;
static int num_to_spoof;
static int num_spoofed;
static int lastx;
static int lasty;

HOOKDEF(BOOL, WINAPI, GetCursorPos,
	_Out_ LPPOINT lpPoint
) {
	ENSURE_STRUCT(lpPoint, POINT);
	BOOL ret = Old_GetCursorPos(lpPoint);

	/* work around the fact that skipping sleeps prevents the human module from making the system look active */
	if (ret && time_skipped.QuadPart != last_skipped.QuadPart) {
		int xres, yres;
		xres = our_GetSystemMetrics(0);
		yres = our_GetSystemMetrics(1);
		if (!num_to_spoof)
			num_to_spoof = (random() % 20) + 10;
		if (num_spoofed < num_to_spoof) {
			lpPoint->x = random() % xres;
			lpPoint->y = random() % yres;
			num_spoofed++;
		}
		else {
			lpPoint->x = lastx;
			lpPoint->y = lasty;
			lastx = lpPoint->x;
			lasty = lpPoint->y;
		}
		last_skipped.QuadPart = time_skipped.QuadPart;
	}
	else if (last_skipped.QuadPart == 0) {
		last_skipped.QuadPart = time_skipped.QuadPart;
	}

	if (ret){
			LOQ_bool("misc", "ii", "x", lpPoint != NULL ? lpPoint->x : 0,
				 "y", lpPoint != NULL ? lpPoint->y : 0);
	}
	else{
		LOQ_bool("misc", "ii", "x", 0, "y", 0);
	}
	return ret;
}

HOOKDEF(DWORD, WINAPI, GetLastError,
	void
)
{
	DWORD ret = Old_GetLastError();
	LOQ_void("misc", "");
	return ret;
}

HOOKDEF(BOOL, WINAPI, GetComputerNameA,
	_Out_	LPSTR lpBuffer,
	_Inout_  LPDWORD lpnSize
) {
	BOOL ret = Old_GetComputerNameA(lpBuffer, lpnSize);
	LOQ_bool("misc", "s", "ComputerName", lpBuffer);
	return ret;
}

HOOKDEF(BOOL, WINAPI, GetComputerNameW,
	_Out_	LPWSTR lpBuffer,
	_Inout_  LPDWORD lpnSize
) {
	BOOL ret = Old_GetComputerNameW(lpBuffer, lpnSize);
	LOQ_bool("misc", "u", "ComputerName", lpBuffer);
	return ret;
}

HOOKDEF(BOOL, WINAPI, GetComputerNameExW,
	__in	int NameType,
	__out	LPWSTR lpBuffer,
	__out	LPDWORD nSize
) {
	const wchar_t* ComputerNames[ComputerNameMax] = {
		L"NETBIOS",
		L"hostname",
		L"domain",
		L"fully.qualified.name",
		L"PHYSICAL-NETBIOS",
		L"physical-hostname",
		L"physical-domain",
		L"physical.fqdn"
	};
	DWORD bufsize = 0;
	if (nSize && *nSize)
		bufsize = *nSize;
	BOOL ret = Old_GetComputerNameExW(NameType, lpBuffer, nSize);
	if (ret && nSize && !*nSize && NameType < ComputerNameMax && wcslen(ComputerNames[NameType]) < bufsize) {
		bufsize = (DWORD)wcslen(ComputerNames[NameType]);
		wcsncpy(lpBuffer, ComputerNames[NameType], bufsize + 1);
		*nSize = bufsize;
	}
	LOQ_bool("misc", "u", "ComputerName", lpBuffer);
	return ret;
}

HOOKDEF(BOOL, WINAPI, GetUserNameA,
	_Out_	LPSTR lpBuffer,
	_Inout_  LPDWORD lpnSize
) {
	BOOL ret = Old_GetUserNameA(lpBuffer, lpnSize);
	LOQ_bool("misc", "s", "Name", lpBuffer);
	return ret;
}

HOOKDEF(BOOL, WINAPI, GetUserNameW,
	_Out_	LPWSTR lpBuffer,
	_Inout_  LPDWORD lpnSize
) {
	BOOL ret = Old_GetUserNameW(lpBuffer, lpnSize);
	LOQ_bool("misc", "u", "Name", lpBuffer);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtLoadDriver,
	__in PUNICODE_STRING DriverServiceName
) {
	NTSTATUS ret = Old_NtLoadDriver(DriverServiceName);
	LOQ_ntstatus("misc", "o", "DriverServiceName", DriverServiceName);
	return ret;
}

static unsigned int asynckeystate_logcount;

HOOKDEF(SHORT, WINAPI, GetAsyncKeyState,
	__in int vKey
) {
	SHORT ret = Old_GetAsyncKeyState(vKey);
	if (asynckeystate_logcount < 50 && ((vKey >= 0x30 && vKey <= 0x39) || (vKey >= 0x41 && vKey <= 0x5a))) {
		asynckeystate_logcount++;
		LOQ_nonzero("windows", "i", "KeyCode", vKey);
	}
	else if (asynckeystate_logcount == 50) {
		asynckeystate_logcount++;
		LOQ_nonzero("windows", "is", "KeyCode", vKey, "Status", "Log limit reached");
	}
	return ret;
}

#define PLUGX_SIGNATURE 0x5658	// 'XV'

HOOKDEF(NTSTATUS, WINAPI, RtlDecompressBuffer,
	__in USHORT CompressionFormat,
	__out PUCHAR UncompressedBuffer,
	__in ULONG UncompressedBufferSize,
	__in PUCHAR CompressedBuffer,
	__in ULONG CompressedBufferSize,
	__out PULONG FinalUncompressedSize
) {
	NTSTATUS ret = Old_RtlDecompressBuffer(CompressionFormat, UncompressedBuffer, UncompressedBufferSize,
		CompressedBuffer, CompressedBufferSize, FinalUncompressedSize);

	LOQ_ntstatus("misc", "pch", "UncompressedBufferAddress", UncompressedBuffer, "UncompressedBuffer",
		*FinalUncompressedSize, UncompressedBuffer, "UncompressedBufferLength", *FinalUncompressedSize);

	if ((NT_SUCCESS(ret) || ret == STATUS_BAD_COMPRESSION_BUFFER) && (*FinalUncompressedSize > 0)) {
		if (g_config.unpacker) {
			DebugOutput("RtlDecompressBuffer hook: scanning region 0x%p size 0x%x.\n", UncompressedBuffer, *FinalUncompressedSize);
			if (g_config.yarascan)
				YaraScan(UncompressedBuffer, *FinalUncompressedSize);
			CapeMetaData->DumpType = COMPRESSION;
			DumpPEsInRange(UncompressedBuffer, *FinalUncompressedSize);
			CapeMetaData->DumpType = UNPACKED_SHELLCODE;
			DumpMemory(UncompressedBuffer, *FinalUncompressedSize);
		}
	}

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, RtlCompressBuffer,
	_In_  USHORT CompressionFormatAndEngine,
	_In_  PUCHAR UncompressedBuffer,
	_In_  ULONG  UncompressedBufferSize,
	_Out_ PUCHAR CompressedBuffer,
	_In_  ULONG  CompressedBufferSize,
	_In_  ULONG  UncompressedChunkSize,
	_Out_ PULONG FinalCompressedSize,
	_In_  PVOID  WorkSpace
) {
	NTSTATUS ret = Old_RtlCompressBuffer(CompressionFormatAndEngine, UncompressedBuffer, UncompressedBufferSize,
		CompressedBuffer, CompressedBufferSize, UncompressedChunkSize, FinalCompressedSize, WorkSpace);

	LOQ_ntstatus("misc", "pbh", "UncompressedBufferAddress", UncompressedBuffer, "UncompressedBuffer",
		ret ? 0 : UncompressedBufferSize, UncompressedBuffer, "UncompressedBufferLength", ret ? 0 : UncompressedBufferSize);

	return ret;

}

HOOKDEF(void, WINAPI, GetSystemInfo,
	__out LPSYSTEM_INFO lpSystemInfo
) {
	int ret = 0;

	Old_GetSystemInfo(lpSystemInfo);

	if (!g_config.no_stealth && lpSystemInfo->dwNumberOfProcessors < SPOOFED_CPU_CORE_NUM)
		lpSystemInfo->dwNumberOfProcessors = SPOOFED_CPU_CORE_NUM;

	LOQ_void("misc", "");

	return;
}

HOOKDEF(NTSTATUS, WINAPI, NtSetInformationProcess,
	__in HANDLE ProcessHandle,
	__in PROCESSINFOCLASS ProcessInformationClass,
	__in PVOID ProcessInformation,
	__in ULONG ProcessInformationLength
) {
	NTSTATUS ret = 0;
	if (!g_config.syscall || ProcessInformationClass != ProcessInstrumentationCallback)
		ret = Old_NtSetInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength);
	if ((ProcessInformationClass == ProcessExecuteFlags || ProcessInformationClass == ProcessBreakOnTermination) && ProcessInformationLength == 4)
		LOQ_ntstatus("process", "ii", "ProcessInformationClass", ProcessInformationClass, "ProcessInformation", *(int*)ProcessInformation);
	else
		LOQ_ntstatus("process", "ib", "ProcessInformationClass", ProcessInformationClass, "ProcessInformation", ProcessInformationLength, ProcessInformation);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtQueryInformationProcess,
	IN HANDLE ProcessHandle,
	IN PROCESSINFOCLASS ProcessInformationClass,
	OUT PVOID ProcessInformation,
	IN ULONG ProcessInformationLength,
	OUT PULONG ReturnLength OPTIONAL
) {
	NTSTATUS ret = Old_NtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);
	LOQ_ntstatus("process", "ib", "ProcessInformationClass", ProcessInformationClass, "ProcessInformation", ProcessInformationLength, ProcessInformation);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtQuerySystemInformation,
	_In_ ULONG SystemInformationClass,
	_Inout_ PVOID SystemInformation,
	_In_ ULONG SystemInformationLength,
	_Out_opt_ PULONG ReturnLength
) {
	NTSTATUS ret;
	char *buf;
	lasterror_t lasterror;
	ENSURE_ULONG(ReturnLength);

	if (SystemInformationClass != SystemProcessInformation || SystemInformation == NULL) {
normal_call:
		ret = Old_NtQuerySystemInformation(SystemInformationClass, SystemInformation, SystemInformationLength, ReturnLength);
		LOQ_ntstatus("misc", "i", "SystemInformationClass", SystemInformationClass);

		if (!g_config.no_stealth && SystemInformationClass == SystemBasicInformation && SystemInformationLength >= sizeof(SYSTEM_BASIC_INFORMATION) && NT_SUCCESS(ret)) {
			PSYSTEM_BASIC_INFORMATION p = (PSYSTEM_BASIC_INFORMATION)SystemInformation;
			p->NumberOfProcessors = SPOOFED_CPU_CORE_NUM;
		}

		/* This is nearly arbitrary and simply designed to test whether the Upatre author(s) or others
		are reading this code */
		if (!g_config.no_stealth && SystemInformationClass == SystemProcessorPerformanceInformation &&
			NT_SUCCESS(ret) && SystemInformationLength >= (sizeof(LARGE_INTEGER) * 3)) {
			PSYSTEM_PROCESSOR_PERFORMANCE_INFORMATION perf_info = (PSYSTEM_PROCESSOR_PERFORMANCE_INFORMATION)SystemInformation;
			perf_info->IdleTime.HighPart |= 2;
		}
		else if (!g_config.no_stealth && SystemInformationClass == SystemPerformanceInformation &&
			NT_SUCCESS(ret) && SystemInformationLength >= sizeof(LARGE_INTEGER)) {
			PLARGE_INTEGER perf_info = (PLARGE_INTEGER)SystemInformation;
			perf_info->HighPart |= 2;
		}

		return ret;
	}

	get_lasterrors(&lasterror);
	buf = calloc(1, SystemInformationLength);
	set_lasterrors(&lasterror);
	if (buf == NULL)
		goto normal_call;

	ret = Old_NtQuerySystemInformation(SystemInformationClass, buf, SystemInformationLength, ReturnLength);
	LOQ_ntstatus("misc", "i", "SystemInformationClass", SystemInformationClass);

	if (SystemInformationLength >= sizeof(SYSTEM_PROCESS_INFORMATION) && NT_SUCCESS(ret)) {
		PSYSTEM_PROCESS_INFORMATION our_p = (PSYSTEM_PROCESS_INFORMATION)buf;
		char *their_last_p = NULL;
		char *their_p = (char *)SystemInformation;
		ULONG lastlen = 0;
		while (1) {
			if (!is_protected_pid((DWORD)(ULONG_PTR)our_p->UniqueProcessId)) {
				PSYSTEM_PROCESS_INFORMATION tmp;
				if (our_p->NextEntryOffset)
					lastlen = our_p->NextEntryOffset;
				else
					lastlen = *ReturnLength - (ULONG)((char *)our_p - buf);
				// make sure we copy all data associated with the entry
				memcpy(their_p, our_p, lastlen);
				tmp = (PSYSTEM_PROCESS_INFORMATION)their_p;
				tmp->NextEntryOffset = lastlen;
				// adjust the only pointer field in the struct so that it points into the user's buffer,
				// but only if the pointer exists, otherwise we'd rewrite a NULL pointer to something not NULL
				if (tmp->ImageName.Buffer)
					tmp->ImageName.Buffer = (PWSTR)(((ULONG_PTR)tmp->ImageName.Buffer - (ULONG_PTR)our_p) + (ULONG_PTR)their_p);
				their_last_p = their_p;
				their_p += lastlen;
			}
			if (!our_p->NextEntryOffset)
				break;
			our_p = (PSYSTEM_PROCESS_INFORMATION)((PCHAR)our_p + our_p->NextEntryOffset);
		}
		if (their_last_p) {
			PSYSTEM_PROCESS_INFORMATION tmp;
			tmp = (PSYSTEM_PROCESS_INFORMATION)their_last_p;
			*ReturnLength = (ULONG)(their_last_p + tmp->NextEntryOffset - (char *)SystemInformation);
			tmp->NextEntryOffset = 0;
		}
	}

	free(buf);

	return ret;
}

static GUID _CLSID_DiskDrive = { 0x4d36e967, 0xe325, 0x11ce, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 };
static GUID _CLSID_CDROM = { 0x4d36e965, 0xe325, 0x11ce, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 };
static GUID _CLSID_Display = { 0x4d36e968, 0xe325, 0x11ce, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 };
static GUID _CLSID_FDC = { 0x4d36e969, 0xe325, 0x11ce, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 };
static GUID _CLSID_HDC = { 0x4d36e96a, 0xe325, 0x11ce, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 };
static GUID _CLSID_FloppyDisk = { 0x4d36e980, 0xe325, 0x11ce, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 };

static char *known_object(IID *cls)
{
	if (!memcmp(cls, &_CLSID_DiskDrive, sizeof(*cls)))
		return "DiskDrive";
	else if (!memcmp(cls, &_CLSID_CDROM, sizeof(*cls)))
		return "CDROM";
	else if (!memcmp(cls, &_CLSID_Display, sizeof(*cls)))
		return "Display";
	else if (!memcmp(cls, &_CLSID_FDC, sizeof(*cls)))
		return "FDC";
	else if (!memcmp(cls, &_CLSID_HDC, sizeof(*cls)))
		return "HDC";
	else if (!memcmp(cls, &_CLSID_FloppyDisk, sizeof(*cls)))
		return "FloppyDisk";

	return NULL;
}

HOOKDEF(HDEVINFO, WINAPI, SetupDiGetClassDevsA,
	_In_opt_ const GUID   *ClassGuid,
	_In_opt_	   PCSTR Enumerator,
	_In_opt_	   HWND   hwndParent,
	_In_		   DWORD  Flags
) {
	IID id1;
	char idbuf[40];
	char *known;
	lasterror_t lasterror;
	HDEVINFO ret = Old_SetupDiGetClassDevsA(ClassGuid, Enumerator, hwndParent, Flags);

	get_lasterrors(&lasterror);

	if (ClassGuid) {
		memcpy(&id1, ClassGuid, sizeof(id1));
		uuid_to_string(id1, idbuf);

		if ((known = known_object(&id1)))
			LOQ_handle("misc", "ss", "ClassGuid", idbuf, "Known", known);
		else
			LOQ_handle("misc", "s", "ClassGuid", idbuf);

		set_lasterrors(&lasterror);
	}
	return ret;
}

HOOKDEF(HDEVINFO, WINAPI, SetupDiGetClassDevsW,
	_In_opt_ const GUID   *ClassGuid,
	_In_opt_	   PCWSTR Enumerator,
	_In_opt_	   HWND   hwndParent,
	_In_		   DWORD  Flags
) {
	IID id1;
	char idbuf[40];
	char *known;
	lasterror_t lasterror;

	get_lasterrors(&lasterror);

	HDEVINFO ret = Old_SetupDiGetClassDevsW(ClassGuid, Enumerator, hwndParent, Flags);
	if (ClassGuid) {
		memcpy(&id1, ClassGuid, sizeof(id1));
		uuid_to_string(id1, idbuf);

		if ((known = known_object(&id1)))
			LOQ_handle("misc", "ss", "ClassGuid", idbuf, "Known", known);
		else
			LOQ_handle("misc", "s", "ClassGuid", idbuf);

		set_lasterrors(&lasterror);
	}
	return ret;
}

HOOKDEF(BOOL, WINAPI, SetupDiGetDeviceRegistryPropertyA,
	_In_	  HDEVINFO		 DeviceInfoSet,
	_In_	  PSP_DEVINFO_DATA DeviceInfoData,
	_In_	  DWORD			Property,
	_Out_opt_ PDWORD		   PropertyRegDataType,
	_Out_opt_ PBYTE			PropertyBuffer,
	_In_	  DWORD			PropertyBufferSize,
	_Out_opt_ PDWORD		   RequiredSize
) {
	BOOL ret;
	ENSURE_DWORD(PropertyRegDataType);
	ENSURE_DWORD(RequiredSize);

	ret = Old_SetupDiGetDeviceRegistryPropertyA(DeviceInfoSet, DeviceInfoData, Property, PropertyRegDataType, PropertyBuffer, PropertyBufferSize, RequiredSize);

	if (!g_config.no_stealth && ret && PropertyBuffer) {
		replace_ci_string_in_buf(PropertyBuffer, *RequiredSize, "VBOX", "DELL_");
		replace_ci_string_in_buf(PropertyBuffer, *RequiredSize, "QEMU", "DELL");
		replace_ci_string_in_buf(PropertyBuffer, *RequiredSize, "VMWARE", "DELL__");
	}

	if (PropertyBuffer)
		LOQ_bool("misc", "ir", "Property", Property, "PropertyBuffer", *PropertyRegDataType, PropertyBufferSize, PropertyBuffer);

	return ret;
}


HOOKDEF(BOOL, WINAPI, SetupDiGetDeviceRegistryPropertyW,
	_In_	  HDEVINFO		 DeviceInfoSet,
	_In_	  PSP_DEVINFO_DATA DeviceInfoData,
	_In_	  DWORD			Property,
	_Out_opt_ PDWORD		   PropertyRegDataType,
	_Out_opt_ PBYTE			PropertyBuffer,
	_In_	  DWORD			PropertyBufferSize,
	_Out_opt_ PDWORD		   RequiredSize
) {
	BOOL ret;
	ENSURE_DWORD(PropertyRegDataType);
	ENSURE_DWORD(RequiredSize);

	ret = Old_SetupDiGetDeviceRegistryPropertyW(DeviceInfoSet, DeviceInfoData, Property, PropertyRegDataType, PropertyBuffer, PropertyBufferSize, RequiredSize);

	if (!g_config.no_stealth && ret && PropertyBuffer) {
		replace_ci_wstring_in_buf((PWCHAR)PropertyBuffer, *RequiredSize / sizeof(WCHAR), L"VBOX", L"DELL_");
		replace_ci_wstring_in_buf((PWCHAR)PropertyBuffer, *RequiredSize / sizeof(WCHAR), L"QEMU", L"DELL");
		replace_ci_wstring_in_buf((PWCHAR)PropertyBuffer, *RequiredSize / sizeof(WCHAR), L"VMWARE", L"DELL__");
	}

	if (PropertyBuffer)
		LOQ_bool("misc", "iR", "Property", Property, "PropertyBuffer", *PropertyRegDataType, PropertyBufferSize, PropertyBuffer);

	return ret;
}

HOOKDEF(BOOL, WINAPI, SetupDiBuildDriverInfoList,
	_In_	HDEVINFO		 DeviceInfoSet,
	_Inout_ PSP_DEVINFO_DATA DeviceInfoData,
	_In_	DWORD			DriverType
) {
	BOOL ret;
	ret = Old_SetupDiBuildDriverInfoList(DeviceInfoSet, DeviceInfoData, DriverType);
	LOQ_bool("misc", "");
	return ret;
}

HOOKDEF(HRESULT, WINAPI, DecodeImageEx,
	__in PVOID pStream, // IStream *
	__in PVOID pMap, // IMapMIMEToCLSID *
	__in PVOID pEventSink, // IUnknown *
	__in_opt LPCWSTR pszMIMETypeParam
) {
	HRESULT ret = Old_DecodeImageEx(pStream, pMap, pEventSink, pszMIMETypeParam);
	LOQ_hresult("misc", "");
	return ret;
}

HOOKDEF(HRESULT, WINAPI, DecodeImage,
	__in PVOID pStream, // IStream *
	__in PVOID pMap, // IMapMIMEToCLSID *
	__in PVOID pEventSink // IUnknown *
) {
	HRESULT ret = Old_DecodeImage(pStream, pMap, pEventSink);
	LOQ_hresult("misc", "");
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, LsaOpenPolicy,
	PLSA_UNICODE_STRING SystemName,
	PVOID ObjectAttributes,
	ACCESS_MASK DesiredAccess,
	PVOID PolicyHandle
) {
	NTSTATUS ret = Old_LsaOpenPolicy(SystemName, ObjectAttributes, DesiredAccess, PolicyHandle);
	LOQ_ntstatus("misc", "");
	return ret;
}

HOOKDEF(DWORD, WINAPI, WNetGetProviderNameW,
	__in DWORD dwNetType,
	__out LPWSTR lpProviderName,
	__inout LPDWORD lpBufferSize
) {
	DWORD ret;
	WCHAR *tmp = calloc(1, (*lpBufferSize + 1) * sizeof(wchar_t));

	if (tmp == NULL)
		return Old_WNetGetProviderNameW(dwNetType, lpProviderName, lpBufferSize);

	ret = Old_WNetGetProviderNameW(dwNetType, tmp, lpBufferSize);

	LOQ_zero("misc", "iu", "NetType", dwNetType, "ProviderName", ret == NO_ERROR ? tmp : L"");

	// WNNC_NET_RDR2SAMPLE, used for vbox detection
	if (!g_config.no_stealth && ret && dwNetType == 0x250000) {
		lasterror_t lasterrors;

		ret = ERROR_NO_NETWORK;
		lasterrors.Win32Error = ERROR_NO_NETWORK;
		lasterrors.NtstatusError = STATUS_ENTRYPOINT_NOT_FOUND;
		lasterrors.Eflags = 0;
	}
	else if (ret == NO_ERROR && lpProviderName) {
		wcscpy(lpProviderName, tmp);
	}

	free(tmp);

	return ret;
}

HOOKDEF(DWORD, WINAPI, RasValidateEntryNameW,
	_In_ LPCWSTR lpszPhonebook,
	_In_ LPCWSTR lpszEntry
) {
	DWORD ret = Old_RasValidateEntryNameW(lpszPhonebook, lpszEntry);
	LOQ_zero("misc", "uu", "Phonebook", lpszPhonebook, "Entry", lpszEntry);
	return ret;
}

HOOKDEF(DWORD, WINAPI, RasConnectionNotificationW,
	_In_ PVOID hrasconn,
	_In_ HANDLE   hEvent,
	_In_ DWORD	dwFlags
) {
	DWORD ret = Old_RasConnectionNotificationW(hrasconn, hEvent, dwFlags);
	LOQ_zero("misc", "");
	return ret;
}

HOOKDEF(BOOL, WINAPI, SystemTimeToTzSpecificLocalTime,
	_In_opt_ LPTIME_ZONE_INFORMATION lpTimeZone,
	_In_	 LPSYSTEMTIME			lpUniversalTime,
	_Out_	LPSYSTEMTIME			lpLocalTime
) {
	BOOL ret = Old_SystemTimeToTzSpecificLocalTime(lpTimeZone, lpUniversalTime, lpLocalTime);
	LOQ_bool("misc", "");
	return ret;
}

HOOKDEF(HRESULT, WINAPI, CLSIDFromProgID,
	_In_ LPCOLESTR lpszProgID,
	_Out_ LPCLSID lpclsid
) {
	HRESULT ret = Old_CLSIDFromProgID(lpszProgID, lpclsid);
	LOQ_hresult("misc", "u", "ProgID", lpszProgID);
	return ret;
}

HOOKDEF(HRESULT, WINAPI, CLSIDFromProgIDEx,
	_In_ LPCOLESTR lpszProgID,
	_Out_ LPCLSID lpclsid
) {
	HRESULT ret = Old_CLSIDFromProgIDEx(lpszProgID, lpclsid);
	LOQ_hresult("misc", "u", "ProgID", lpszProgID);
	return ret;
}

HOOKDEF(BOOL, WINAPI, GetCurrentHwProfileW,
	_Out_ LPHW_PROFILE_INFO lpHwProfileInfo
) {
	BOOL ret = Old_GetCurrentHwProfileW(lpHwProfileInfo);
	LOQ_bool("misc", "uu", "ProfileGUID", lpHwProfileInfo->szHwProfileGuid, "ProfileName", lpHwProfileInfo->szHwProfileName);
	return ret;
}

HOOKDEF(BOOL, WINAPI, IsUserAdmin,
	void
) {
	BOOL ret = Old_IsUserAdmin();
	LOQ_bool("misc", "");
	return ret;
}

HOOKDEF(void, WINAPI, GlobalMemoryStatus,
	_Out_ LPMEMORYSTATUS lpBuffer
) {
	BOOL ret = TRUE;
	Old_GlobalMemoryStatus(lpBuffer);
	if (!g_config.no_stealth && lpBuffer->dwTotalPhys < SPOOFED_RAM)
		lpBuffer->dwTotalPhys = (SIZE_T)SPOOFED_RAM;
	LOQ_void("misc", "ii", "MemoryLoad", lpBuffer->dwMemoryLoad, "TotalPhysicalMB", lpBuffer->dwTotalPhys / (1024 * 1024));
}

HOOKDEF(BOOL, WINAPI, GlobalMemoryStatusEx,
	_Out_ LPMEMORYSTATUSEX lpBuffer
) {
	BOOL ret = Old_GlobalMemoryStatusEx(lpBuffer);
	if (ret && !g_config.no_stealth && lpBuffer->ullTotalPhys < SPOOFED_RAM)
		lpBuffer->ullTotalPhys = SPOOFED_RAM;
	LOQ_void("misc", "ii", "MemoryLoad", lpBuffer->dwMemoryLoad, "TotalPhysicalMB", lpBuffer->ullTotalPhys / (1024 * 1024));
	return ret;
}

HOOKDEF(BOOL, WINAPI, GetPhysicallyInstalledSystemMemory,
	_Out_ PULONGLONG TotalMemoryInKilobytes
) {
	BOOL ret = Old_GetPhysicallyInstalledSystemMemory(TotalMemoryInKilobytes);
	if (ret && !g_config.no_stealth && (*TotalMemoryInKilobytes * 1024) < SPOOFED_RAM)
		*TotalMemoryInKilobytes = SPOOFED_RAM / 1024;
	LOQ_void("misc", "i", "TotalMemoryInKilobytes", *TotalMemoryInKilobytes);
	return ret;
}

HOOKDEF(BOOL, WINAPI, SystemParametersInfoA,
	_In_	UINT  uiAction,
	_In_	UINT  uiParam,
	_Inout_ PVOID pvParam,
	_In_	UINT  fWinIni
) {
	BOOL ret = Old_SystemParametersInfoA(uiAction, uiParam, pvParam, fWinIni);
	if (ret && (uiAction == SPI_SETDESKWALLPAPER || uiAction == SPI_GETDESKWALLPAPER))
		LOQ_bool("misc", "hhs", "Action", uiAction, "uiParam", uiParam, "pvParam", pvParam);
	else
		LOQ_bool("misc", "hh", "Action", uiAction, "uiParam", uiParam);

	return ret;
}

HOOKDEF(BOOL, WINAPI, SystemParametersInfoW,
	_In_	UINT  uiAction,
	_In_	UINT  uiParam,
	_Inout_ PVOID pvParam,
	_In_	UINT  fWinIni
) {
	BOOL ret = Old_SystemParametersInfoW(uiAction, uiParam, pvParam, fWinIni);
	if (ret && (uiAction == SPI_SETDESKWALLPAPER || uiAction == SPI_GETDESKWALLPAPER))
		LOQ_bool("misc", "hhu", "Action", uiAction, "uiParam", uiParam, "pvParam", pvParam);
	else
		LOQ_bool("misc", "hh", "Action", uiAction, "uiParam", uiParam);

	return ret;
}

HOOKDEF(HRESULT, WINAPI, PStoreCreateInstance,
	_Out_ PVOID **ppProvider,
	_In_  VOID *pProviderID,
	_In_  VOID *pReserved,
	_In_  DWORD dwFlags
) {
	HRESULT ret = Old_PStoreCreateInstance(ppProvider, pProviderID, pReserved, dwFlags);
	LOQ_hresult("misc", "");
	return ret;
}

HOOKDEF(void, WINAPIV, srand,
	unsigned int seed
)
{
	int ret = 0;	// needed for LOQ_void

	Old_srand(seed);

	LOQ_void("misc", "h", "seed", seed);
}

HOOKDEF(LPSTR, WINAPI, lstrcpynA,
  _Out_ LPSTR   lpString1,
  _In_  LPSTR   lpString2,
  _In_  int	 iMaxLength
)
{
	LPSTR ret;

	ret = Old_lstrcpynA(lpString1, lpString2, iMaxLength);

	LOQ_nonzero("misc", "u", "String", lpString1);

	return ret;
}

HOOKDEF(int, WINAPI, lstrcmpiA,
  _In_  LPCSTR   lpString1,
  _In_  LPCSTR   lpString2
)
{
	int ret;

	ret = Old_lstrcmpiA(lpString1, lpString2);

	LOQ_nonzero("misc", "ss", "String1", lpString1, "String2", lpString2);

	return ret;
}

HOOKDEF(HRSRC, WINAPI, FindResourceExA,
	HMODULE hModule,
	LPCSTR lpType,
	LPCSTR lpName,
	WORD wLanguage
)
{
	HRSRC ret = Old_FindResourceExA(hModule, lpType, lpName, wLanguage);

	char type_id[8];
	if (IS_INTRESOURCE(lpType)) {
		snprintf(type_id, sizeof type_id, "#%hu", (WORD)lpType);
		lpType = type_id;
	}

	char name_id[8];
	if (IS_INTRESOURCE(lpName)) {
		snprintf(name_id, sizeof name_id, "#%hu", (WORD)lpName);
		lpName = name_id;
	}

	LOQ_handle("misc", "pssh", "Module", hModule, "Type", lpType, "Name", lpName, "Language", wLanguage);

	return ret;
}

HOOKDEF(HRSRC, WINAPI, FindResourceExW,
	HMODULE hModule,
	LPCWSTR lpType,
	LPCWSTR lpName,
	WORD wLanguage
)
{
	HRSRC ret = Old_FindResourceExW(hModule, lpType, lpName, wLanguage);

	wchar_t type_id[8];
	if (IS_INTRESOURCE(lpType)) {
		swprintf_s(type_id, sizeof(type_id), L"#%hu", (WORD)lpType);
		lpType = type_id;
	}

	wchar_t name_id[8];
	if (IS_INTRESOURCE(lpName)) {
		swprintf_s(name_id, sizeof(name_id), L"#%hu", (WORD)lpName);
		lpName = name_id;
	}

	LOQ_handle("misc", "puuh", "Module", hModule, "Type", lpType, "Name", lpName, "Language", wLanguage);

	return ret;
}

HOOKDEF(HGLOBAL, WINAPI, LoadResource,
  _In_opt_ HMODULE hModule,
  _In_	 HRSRC   hResInfo
)
{
	HGLOBAL ret = Old_LoadResource(hModule, hResInfo);

	LOQ_handle("misc", "pp", "Module", hModule, "ResourceInfo", hResInfo);

	return ret;
}

HOOKDEF(LPVOID, WINAPI, LockResource,
  _In_ HGLOBAL hResData
)
{
	LPVOID ret = Old_LockResource(hResData);

	LOQ_nonnull("misc", "p", "ResourceData", hResData);

	return ret;
}

HOOKDEF(DWORD, WINAPI, SizeofResource,
	_In_opt_ HMODULE hModule,
	_In_	 HRSRC   hResInfo
)
{
	DWORD ret = Old_SizeofResource(hModule, hResInfo);

	LOQ_nonzero("misc", "pp", "ModuleHandle", hModule, "ResourceInfo", hResInfo);

	return ret;
}

HOOKDEF(BOOL, WINAPI, EnumResourceTypesExA,
	_In_opt_ HMODULE		 hModule,
	_In_	 ENUMRESTYPEPROC lpEnumFunc,
	_In_	 LONG_PTR		lParam,
	_In_	 DWORD		   dwFlags,
	_In_	 LANGID		  LangId
) {
	BOOL ret = TRUE;
	LOQ_bool("misc", "ppphh",
		"ModuleHandle", hModule,
		"EnumFunc", lpEnumFunc,
		"Parameter", lParam,
		"Flags", dwFlags,
		"LangId", LangId
	);
	return Old_EnumResourceTypesExA(hModule, lpEnumFunc, lParam, dwFlags, LangId);;
}

HOOKDEF(BOOL, WINAPI, EnumResourceTypesExW,
	_In_opt_ HMODULE		 hModule,
	_In_	 ENUMRESTYPEPROC lpEnumFunc,
	_In_	 LONG_PTR		lParam,
	_In_	 DWORD		   dwFlags,
	_In_	 LANGID		  LangId
) {
	BOOL ret = TRUE;
	LOQ_bool("misc", "ppphh",
		"ModuleHandle", hModule,
		"EnumFunc", lpEnumFunc,
		"Parameter", lParam,
		"Flags", dwFlags,
		"LangId", LangId
	);
	return Old_EnumResourceTypesExW(hModule, lpEnumFunc, lParam, dwFlags, LangId);;
}

HOOKDEF(BOOL, WINAPI, EnumCalendarInfoA,
	CALINFO_ENUMPROCA lpCalInfoEnumProc,
	LCID			  Locale,
	CALID			 Calendar,
	CALTYPE		   CalType
) {
	BOOL ret = TRUE;
	LOQ_bool("misc", "phhh",
		"CalInfoEnumProc", lpCalInfoEnumProc,
		"Locale", Locale,
		"Calendar", Calendar,
		"CalType", CalType
	);
	return Old_EnumCalendarInfoA(lpCalInfoEnumProc, Locale, Calendar, CalType);
}

HOOKDEF(BOOL, WINAPI, EnumCalendarInfoW,
	CALINFO_ENUMPROCA lpCalInfoEnumProc,
	LCID			  Locale,
	CALID			 Calendar,
	CALTYPE		   CalType
) {
	BOOL ret = TRUE;
	LOQ_bool("misc", "phhh",
		"CalInfoEnumProc", lpCalInfoEnumProc,
		"Locale", Locale,
		"Calendar", Calendar,
		"CalType", CalType
	);
	return Old_EnumCalendarInfoW(lpCalInfoEnumProc, Locale, Calendar, CalType);
}

HOOKDEF(BOOL, WINAPI, EnumTimeFormatsA,
	TIMEFMT_ENUMPROCA lpTimeFmtEnumProc,
	LCID			  Locale,
	DWORD			 dwFlags
) {
	BOOL ret = TRUE;
	LOQ_bool("misc", "phh",
		"TimeFmtEnumProc", lpTimeFmtEnumProc,
		"Locale", Locale,
		"Flags", dwFlags
	);
	return Old_EnumTimeFormatsA(lpTimeFmtEnumProc, Locale, dwFlags);
}

HOOKDEF(BOOL, WINAPI, EnumTimeFormatsW,
	TIMEFMT_ENUMPROCA lpTimeFmtEnumProc,
	LCID			  Locale,
	DWORD			 dwFlags
) {
	BOOL ret = TRUE;
	LOQ_bool("misc", "phh",
		"TimeFmtEnumProc", lpTimeFmtEnumProc,
		"Locale", Locale,
		"Flags", dwFlags
	);
	return Old_EnumTimeFormatsW(lpTimeFmtEnumProc, Locale, dwFlags);
}

HOOKDEF(NTSTATUS, WINAPI, NtCreateTransaction,
	PHANDLE			TransactionHandle,
	ACCESS_MASK		DesiredAccess,
	POBJECT_ATTRIBUTES ObjectAttributes,
	LPGUID			 Uow,
	HANDLE			 TmHandle,
	ULONG			  CreateOptions,
	ULONG			  IsolationLevel,
	ULONG			  IsolationFlags,
	PLARGE_INTEGER	 Timeout,
	PUNICODE_STRING	Description
) {
	NTSTATUS ret = Old_NtCreateTransaction(TransactionHandle, DesiredAccess, ObjectAttributes, Uow, TmHandle, CreateOptions, IsolationLevel, IsolationFlags, Timeout, Description);
	LOQ_ntstatus("misc", "PhObphhhio",
		"TransactionHandle", TransactionHandle,
		"DesiredAccess", DesiredAccess,
		"ObjectAttributes", ObjectAttributes,
		"UnitOfWork", sizeof (GUID), Uow,
		"TmHandle", TmHandle,
		"CreateOptions", CreateOptions,
		"IsolationLevel", IsolationLevel,
		"IsolationFlags", IsolationFlags,
		"Timeout", Timeout,
		"Description", Description
	);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtOpenTransaction,
	PHANDLE			TransactionHandle,
	ACCESS_MASK		DesiredAccess,
	POBJECT_ATTRIBUTES ObjectAttributes,
	LPGUID			 Uow,
	HANDLE			 TmHandle
) {
	NTSTATUS ret = Old_NtOpenTransaction(TransactionHandle, DesiredAccess, ObjectAttributes, Uow, TmHandle);
	LOQ_ntstatus("misc", "PhObp",
		"TransactionHandle", TransactionHandle,
		"DesiredAccess", DesiredAccess,
		"ObjectAttributes", ObjectAttributes,
		"UnitOfWork", sizeof (GUID), Uow,
		"TmHandle", TmHandle
	);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtRollbackTransaction,
	HANDLE  TransactionHandle,
	BOOLEAN Wait
) {
	NTSTATUS ret = Old_NtRollbackTransaction(TransactionHandle, Wait);
	LOQ_ntstatus("misc", "pi", "TransactionHandle", TransactionHandle, "Wait", Wait);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtCommitTransaction,
	HANDLE  TransactionHandle,
	BOOLEAN Wait
) {
	NTSTATUS ret = Old_NtCommitTransaction(TransactionHandle, Wait);
	LOQ_ntstatus("misc", "pi", "TransactionHandle", TransactionHandle, "Wait", Wait);
	return ret;
}

HOOKDEF(BOOL, WINAPI, RtlSetCurrentTransaction,
	_In_ HANDLE	 TransactionHandle
) {
	BOOL ret = Old_RtlSetCurrentTransaction(TransactionHandle);
	LOQ_bool("misc", "p", "TransactionHandle", TransactionHandle);
	return ret;
}

HOOKDEF(HRESULT, WINAPI, OleConvertOLESTREAMToIStorage,
	IN LPOLESTREAM		  lpolestream,
	OUT LPSTORAGE		   pstg,
	IN const DVTARGETDEVICE *ptd
) {
	void *buf = NULL; uintptr_t len = 0;

	HRESULT ret = Old_OleConvertOLESTREAMToIStorage(lpolestream, pstg, ptd);

#ifndef _WIN64
	if (lpolestream != NULL) {
		buf = (PVOID)*((uint8_t *) lpolestream + 8);
		len = *((uint8_t *) lpolestream + 12);
	}
#endif

	LOQ_bool("misc", "b", "OLE2", len, buf);
	return ret;
}

HOOKDEF(HANDLE, WINAPI, HeapCreate,
  _In_ DWORD  flOptions,
  _In_ SIZE_T dwInitialSize,
  _In_ SIZE_T dwMaximumSize
)
{
	HANDLE ret;
	ret = Old_HeapCreate(flOptions, dwInitialSize, dwMaximumSize);
	LOQ_nonnull("misc", "ihh", "Options", flOptions, "InitialSize", dwInitialSize, "MaximumSize", dwMaximumSize);
	return ret;
}

HOOKDEF(BOOL, WINAPI, FlsAlloc,
	_In_ PFLS_CALLBACK_FUNCTION lpCallback
) {
	BOOL ret = Old_FlsAlloc(lpCallback);
	LOQ_bool("misc", "p", "Callback", lpCallback);
	return ret;
}

HOOKDEF(BOOL, WINAPI, FlsSetValue,
	_In_	 DWORD dwFlsIndex,
	_In_opt_ PVOID lpFlsData
) {
	BOOL ret = Old_FlsSetValue(dwFlsIndex, lpFlsData);
	LOQ_bool("misc", "ip", "Index", dwFlsIndex, "Data", lpFlsData);
	return ret;
}


HOOKDEF(PVOID, WINAPI, FlsGetValue,
	_In_	 DWORD dwFlsIndex
) {
	PVOID ret = Old_FlsGetValue(dwFlsIndex);
	LOQ_nonnull("misc", "ip", "Index", dwFlsIndex, "ReturnValue", ret);
	return ret;
}

HOOKDEF(BOOL, WINAPI, FlsFree,
	_In_	 DWORD dwFlsIndex
) {
	BOOL ret = Old_FlsFree(dwFlsIndex);
	LOQ_bool("misc", "ip", "Index", dwFlsIndex);
	return ret;
}


HOOKDEF(PVOID, WINAPI, LocalAlloc,
	_In_ UINT uFlags,
	_In_ SIZE_T uBytes)
{
	PVOID ret = Old_LocalAlloc(uFlags, uBytes);
	LOQ_nonnull("misc", "ii", "Flags", uFlags, "Bytes", uBytes);
	return ret;
}

HOOKDEF(VOID, WINAPI, LocalFree,
	HLOCAL hMem)
{
	int ret = 0;
	Old_LocalFree(hMem);
	LOQ_void("misc", "p", "SourceBuffer", hMem);
}

#define MSGFLT_ADD 1
#define MSGFLT_REMOVE 2
HOOKDEF(BOOL, WINAPI, ChangeWindowMessageFilter,
	UINT  message,
	DWORD dwFlag
)
{
	BOOL ret;
	if (dwFlag != MSGFLT_REMOVE && dwFlag != MSGFLT_ADD) {
		ret = FALSE;
		SetLastError(ERROR_INVALID_PARAMETER);
	}
	else
		ret = Old_ChangeWindowMessageFilter(message, dwFlag);
	LOQ_bool("misc", "ii", "message", message, "dwFlag", dwFlag);
	return ret;
}

HOOKDEF(LPWSTR, WINAPI, rtcEnvironBstr,
	struct envstruct *es
)
{
	LPWSTR ret = Old_rtcEnvironBstr(es);
	LOQ_bool("misc", "uu", "EnvVar", es->envstr, "EnvStr", ret);
	if (ret && !wcsicmp(es->envstr, L"userdomain"))
		// replace first char so it differs from computername
		*ret = '#';
	return ret;
}

HOOKDEF(HKL, WINAPI, GetKeyboardLayout,
	DWORD idThread
)
{
	HKL ret = Old_GetKeyboardLayout(idThread);
	if (g_config.lang)
		ret = (HKL)(DWORD_PTR)g_config.lang;
	const char* LanguageName = NULL;
	if (ret)
		LanguageName = GetLanguageName((LANGID)ret);
	if (LanguageName)
		LOQ_nonnull("misc", "ps", "KeyboardLayout", (DWORD_PTR)ret & 0xFFFF, "LanguageName", LanguageName);
	else
		LOQ_nonnull("misc", "p", "KeyboardLayout", (DWORD_PTR)ret & 0xFFFF);
	return ret;
}

HOOKDEF(VOID, WINAPI, RtlMoveMemory,
	_Out_	   VOID UNALIGNED *Destination,
	_In_  const VOID UNALIGNED *Source,
	_In_		SIZE_T		 Length
)
{
	int ret = 0;
	Old_RtlMoveMemory(Destination, Source, Length);
	LOQ_void("misc", "bppi", "Destination", Length, Destination, "Source", Source, "destination", Destination, "Length", Length);
	return;
}

HOOKDEF(void, WINAPI, OutputDebugStringA,
	LPCSTR lpOutputString
)
{
	int ret = 0;
	Old_OutputDebugStringA(lpOutputString);
	LOQ_void("misc", "s", "OutputString", lpOutputString);
	return;
}

HOOKDEF(void, WINAPI, OutputDebugStringW,
	LPCWSTR lpOutputString
)
{
	int ret = 0;
	Old_OutputDebugStringW(lpOutputString);
	LOQ_void("misc", "u", "OutputString", lpOutputString);
	return;
}

HOOKDEF(void, WINAPI, SysFreeString,
	BSTR bstrString
)
{
	int ret = 0;
	if (SysStringLen(bstrString) > 3)
		LOQ_void("misc", "u", "String", bstrString);
	Old_SysFreeString(bstrString);
	return;
}

HOOKDEF_NOTAIL(WINAPI, ScriptIsComplex,
	const WCHAR *pwcInChars,
	int cInChars,
	DWORD dwFlags
)
{
	DWORD ret = 0;
	if (cInChars > 1)
		LOQ_void("misc", "uii", "pwcInChars", pwcInChars, "cInChars", cInChars, "dwFlags", dwFlags);
	return ret;
}

HOOKDEF(int, WINAPI, StrCmpNICW,
	_In_ LPCWSTR pszStr1,
	_In_ LPCWSTR pszStr2,
	_In_ int nChar
)
{
	int ret;
	ret = Old_StrCmpNICW(pszStr1, pszStr2, nChar);
	LOQ_nonzero("misc", "uui", "String1", pszStr1, "String2", pszStr2, "nChar", nChar);
	return ret;
}

HOOKDEF(HRESULT, WINAPI, VarBstrCat,
	_In_ BSTR bstrLeft,
	_In_ BSTR bstrRight,
	_In_ LPBSTR pbstrResult
)
{
	HRESULT ret = Old_VarBstrCat(bstrLeft, bstrRight, pbstrResult);
	LOQ_void("misc", "uuu", "bstrLeft", bstrLeft, "bstrRight", bstrRight, "pbstrResult", *pbstrResult);
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, rtcCreateObject2,
	WORD *arg1,
	LPCOLESTR arg2,
	wchar_t arg3
)
{
	DWORD ret = 0;
	LOQ_void("misc", "u", "ProgID", arg2);
	return ret;
}

HOOKDEF(BOOL, WINAPI, RtlDosPathNameToNtPathName_U,
	_In_	   PCWSTR DosFileName,
	_Out_	  PUNICODE_STRING NtFileName,
	_Out_opt_  PWSTR* FilePath,
	_Out_opt_  VOID* DirectoryInfo
)
{
	BOOL ret = Old_RtlDosPathNameToNtPathName_U(DosFileName, NtFileName, FilePath, DirectoryInfo);
	LOQ_bool("misc", "u", "DosFileName", DosFileName);
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, DownloadFile,
	LPCSTR url,
	LPCSTR path,
	int flag
)
{
	DWORD ret = 0;
	LOQ_void("network", "ssi", "URL", url,"Path", path, "Flag",flag);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtQueryLicenseValue,
	__in		PUNICODE_STRING Name,
	__in_opt	ULONG* Type,
	__in_opt	PVOID Buffer,
	__in		ULONG Length,
	__in		ULONG* DataLength
) {
	WCHAR VMDetection[] = L"Kernel-VMDetection-Private";
	NTSTATUS ret = Old_NtQueryLicenseValue(Name, Type, Buffer, Length, DataLength);
	if (NT_SUCCESS(ret) && Buffer && !wcsncmp(Name->Buffer, VMDetection, Name->Length))
		*(PBOOL)Buffer = FALSE;
	LOQ_ntstatus("system", "oP", "Name", Name, "Type", Type);
	return ret;
}

HOOKDEF(int, WINAPI, MultiByteToWideChar,
	__in		UINT	CodePage,
	__in		DWORD	dwFlags,
	__in		LPCCH	lpMultiByteStr,
	__in		int		cbMultiByte,
	__out_opt	LPWSTR	lpWideCharStr,
	__in		int		cchWideChar
) {
	DWORD ret = 0;
	if (CodePage == CP_ACP || CodePage == CP_UTF8)
		LOQ_zero("misc", "s", "String", lpMultiByteStr);
	return Old_MultiByteToWideChar(CodePage, dwFlags, lpMultiByteStr, cbMultiByte, lpWideCharStr, cchWideChar);
}

HOOKDEF(int, WINAPI, WideCharToMultiByte,
	__in		UINT	CodePage,
	__in		DWORD	dwFlags,
	__in		LPCWCH	lpWideCharStr,
	__in		int		cchWideChar,
	__out_opt	LPSTR	lpMultiByteStr,
	__in		int		cbMultiByte,
	__in_opt	LPCCH	lpDefaultChar,
	__out_opt	LPBOOL	lpUsedDefaultChar
) {
	DWORD ret = 0;
	if (CodePage == CP_ACP || CodePage == CP_UTF8)
		LOQ_zero("misc", "u", "String", lpWideCharStr);
	return Old_WideCharToMultiByte(CodePage, dwFlags, lpWideCharStr, cchWideChar, lpMultiByteStr, cbMultiByte, lpDefaultChar, lpUsedDefaultChar);
}

HOOKDEF(LPSTR, WINAPI, GetCommandLineA,
	void
) {
	LPSTR ret = Old_GetCommandLineA();
	LOQ_nonnull("misc", "s", "CommandLine", ret);
	return ret;
}

HOOKDEF(LPWSTR, WINAPI, GetCommandLineW,
	void
) {
	LPWSTR ret = Old_GetCommandLineW();
	LOQ_nonnull("misc", "u", "CommandLine", ret);
	return ret;
}

HOOKDEF(LPWSTR, WINAPI, CommandLineToArgvW,
	__in LPWSTR lpCmdLine,
	__out int *pNumArgs
) {
	LPWSTR ret = Old_CommandLineToArgvW(lpCmdLine, pNumArgs);
	LOQ_nonnull("misc", "ui", "CommandLine", lpCmdLine, "NumArgs", *pNumArgs);
	return ret;
}

HOOKDEF(BOOL, WINAPI, EnumDisplayDevicesA,
	_In_	LPCSTR  lpDevice,
	_In_	DWORD  iDevNum,
	_Out_   PDISPLAY_DEVICEA lpDisplayDevice,
	_In_	DWORD  dwFlags
) {
	const char* keywords[] = {
		"microsoft hyper-v video",
		"virtual",
		"vmware",
		"standard vga graphics adapter",
		"microsoft basic display adapter"
	};
	int keywords_size = sizeof(keywords) / sizeof(keywords[0]);

	const char replacement[] = "NVIDIA GeForce RTX 3060";

	BOOL ret = Old_EnumDisplayDevicesA(lpDevice, iDevNum, lpDisplayDevice, dwFlags);
	for (int i = 0; i < keywords_size; i++) {
		if (stristr(lpDisplayDevice->DeviceString, keywords[i]) != NULL) {
			snprintf(lpDisplayDevice->DeviceString, strlen(replacement) + 1, replacement);
			break;
		}
	}
	LOQ_bool("misc", "s", "DeviceString", lpDisplayDevice->DeviceString);
	return ret;
}

HOOKDEF(BOOL, WINAPI, EnumDisplayDevicesW,
	_In_	LPCWSTR  lpDevice,
	_In_	DWORD  iDevNum,
	_Out_   PDISPLAY_DEVICEW lpDisplayDevice,
	_In_	DWORD  dwFlags
) {
	const wchar_t* keywords[] = {
		L"microsoft hyper-v video",
		L"virtual",
		L"vmware",
		L"standard vga graphics adapter",
		L"microsoft basic display adapter"
	};
	int keywords_size = sizeof(keywords) / sizeof(keywords[0]);

	const wchar_t replacement[] = L"NVIDIA GeForce RTX 3060";

	BOOL ret = Old_EnumDisplayDevicesW(lpDevice, iDevNum, lpDisplayDevice, dwFlags);
	for (int i = 0; i < keywords_size; i++) {
		if (wcsistr(lpDisplayDevice->DeviceString, keywords[i]) != NULL) {
			swprintf(lpDisplayDevice->DeviceString, wcslen(replacement) + 1, replacement);
			break;
		}
	}
	LOQ_bool("misc", "u", "DeviceString", lpDisplayDevice->DeviceString);
	return ret;
}

HOOKDEF(UINT, WINAPI, MsiInstallProductA,
	_In_	LPCSTR	szPackagePath,
	_In_	LPCSTR	szCommandLine
) {
	UINT ret = Old_MsiInstallProductA(szPackagePath, szCommandLine);
	LOQ_zero("misc", "ss", "PackagePath", szPackagePath, "CommandLine", szCommandLine);
	return ret;
}

HOOKDEF(UINT, WINAPI, MsiInstallProductW,
	_In_	LPCWSTR	szPackagePath,
	_In_	LPCWSTR	szCommandLine
) {
	UINT ret = Old_MsiInstallProductW(szPackagePath, szCommandLine);
	LOQ_zero("misc", "uu", "PackagePath", szPackagePath, "CommandLine", szCommandLine);
	return ret;
}

HOOKDEF(ULONG, __fastcall, vDbgPrintExWithPrefixInternal,
	__in  PCH Prefix,
	__in  ULONG ComponentId,
	__in  ULONG Level,
	__in  PCHAR Format,
	__in  va_list arglist,
	__in  BOOLEAN HandleBreakpoint
) {
    UCHAR Buffer[512];
    size_t cb = strlen(Prefix);
    strcpy(Buffer, Prefix);
    cb = _vsnprintf(Buffer + cb, sizeof(Buffer) - cb, Format, arglist) + cb;

    if (cb == -1) {
        cb = sizeof(Buffer);
        Buffer[sizeof(Buffer) - 1] = '\n';
    }

	DebugOutput("%s", Buffer);

    return Old_vDbgPrintExWithPrefixInternal(Prefix, ComponentId, Level, Format, arglist, HandleBreakpoint);
}

HOOKDEF(DWORD, WINAPI, MapFileAndCheckSumA,
	_In_  PCSTR  Filename,
	_Out_ PDWORD HeaderSum,
	_Out_ PDWORD CheckSum
) {
	DWORD ret = Old_MapFileAndCheckSumA(Filename, HeaderSum, CheckSum);

	if (HeaderSum && CheckSum)
		*CheckSum = *HeaderSum;

	if (HeaderSum && CheckSum)
		LOQ_zero("misc", "fhh", "Filename", Filename, "HeaderSum", *HeaderSum, "CheckSum", *CheckSum);
	else
		LOQ_zero("misc", "f", "Filename", Filename);

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtPowerInformation,
	__in		POWER_INFORMATION_LEVEL InformationLevel,
	__in_opt	PVOID                   InputBuffer,
	__in		ULONG                   InputBufferLength,
	__out_opt	PVOID                   OutputBuffer,
	__in		ULONG                   OutputBufferLength
) {
	NTSTATUS ret = Old_NtPowerInformation(InformationLevel, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength);
	if (ret == 0 && OutputBuffer && InformationLevel == SystemPowerCapabilities && OutputBufferLength >= sizeof(SYSTEM_POWER_CAPABILITIES)) {
		// Most VM systems does not support either S0 or S3 sleep, which can be used to detect the presence of a VM.
		// S0, S4 and S5 being enabled is typical for a normal Modern Standby machine. 
		SYSTEM_POWER_CAPABILITIES* ptr = (SYSTEM_POWER_CAPABILITIES *)OutputBuffer;
		ptr->AoAc = 1;
		ptr->SystemS4 = 1;
		ptr->SystemS5 = 1;
		ptr->ThermalControl = 1;
	}
	LOQ_ntstatus("device", "ibb",
		"InformationLevel", InformationLevel,
		"InputBuffer", InputBufferLength, InputBuffer,
		"OutputBuffer", OutputBufferLength, OutputBuffer);
	return ret;
}

/* >>> AUTOHOOK_pa_alk_004_baseboard_info_checker_rewrites_8 BEGIN <<< */
// -> hook_misc.c に追加 | category="misc" | winapi:Authorization
// REVIEW: 引数 pSid: 型 PSID は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, AddAccessAllowedAce, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Inout_ PACL pAcl,
	_In_ DWORD dwAceRevision,
	_In_ DWORD AccessMask,
	_In_ PSID pSid
) {
	BOOL ret;
	ret = Old_AddAccessAllowedAce(pAcl, dwAceRevision, AccessMask, pSid);
	LOQ_bool("misc", "Piip", "pAcl", pAcl, "dwAceRevision", dwAceRevision, "AccessMask", AccessMask, "pSid", pSid);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Authorization
// REVIEW: 引数 NewState: 型 PTOKEN_PRIVILEGES は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, AdjustTokenPrivileges, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE TokenHandle,
	_In_ BOOL DisableAllPrivileges,
	_In_opt_ PTOKEN_PRIVILEGES NewState,
	_In_ DWORD BufferLength,
	_Out_opt_ PTOKEN_PRIVILEGES PreviousState,
	_Out_opt_ PDWORD ReturnLength
) {
	BOOL ret;
	ret = Old_AdjustTokenPrivileges(TokenHandle, DisableAllPrivileges, NewState, BufferLength, PreviousState, ReturnLength);
	LOQ_bool("misc", "pipiPI", "TokenHandle", TokenHandle, "DisableAllPrivileges", DisableAllPrivileges, "NewState", NewState, "BufferLength", BufferLength, "PreviousState", PreviousState, "ReturnLength", ReturnLength);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Authorization
// REVIEW: 引数 NewState: 型 PTOKEN_PRIVILEGES は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, AdjustTokenPrivilegesW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE TokenHandle,
	_In_ BOOL DisableAllPrivileges,
	_In_opt_ PTOKEN_PRIVILEGES NewState,
	_In_ DWORD BufferLength,
	_Out_opt_ PTOKEN_PRIVILEGES PreviousState,
	_Out_opt_ PDWORD ReturnLength
) {
	BOOL ret;
	ret = Old_AdjustTokenPrivilegesW(TokenHandle, DisableAllPrivileges, NewState, BufferLength, PreviousState, ReturnLength);
	LOQ_bool("misc", "pipiPI", "TokenHandle", TokenHandle, "DisableAllPrivileges", DisableAllPrivileges, "NewState", NewState, "BufferLength", BufferLength, "PreviousState", PreviousState, "ReturnLength", ReturnLength);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Authorization
// REVIEW: 引数 pIdentifierAuthority: 型 PSID_IDENTIFIER_AUTHORITY は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, AllocateAndInitializeSid, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ PSID_IDENTIFIER_AUTHORITY pIdentifierAuthority,
	_In_ BYTE nSubAuthorityCount,
	_In_ DWORD dwSubAuthority0,
	_In_ DWORD dwSubAuthority1,
	_In_ DWORD dwSubAuthority2,
	_In_ DWORD dwSubAuthority3,
	_In_ DWORD dwSubAuthority4,
	_In_ DWORD dwSubAuthority5,
	_In_ DWORD dwSubAuthority6,
	_In_ DWORD dwSubAuthority7,
	_Out_ PSID* pSid
) {
	BOOL ret;
	ret = Old_AllocateAndInitializeSid(pIdentifierAuthority, nSubAuthorityCount, dwSubAuthority0, dwSubAuthority1, dwSubAuthority2, dwSubAuthority3, dwSubAuthority4, dwSubAuthority5, dwSubAuthority6, dwSubAuthority7, pSid);
	LOQ_bool("misc", "piiiiiiiiiP", "pIdentifierAuthority", pIdentifierAuthority, "nSubAuthorityCount", nSubAuthorityCount, "dwSubAuthority0", dwSubAuthority0, "dwSubAuthority1", dwSubAuthority1, "dwSubAuthority2", dwSubAuthority2, "dwSubAuthority3", dwSubAuthority3, "dwSubAuthority4", dwSubAuthority4, "dwSubAuthority5", dwSubAuthority5, "dwSubAuthority6", dwSubAuthority6, "dwSubAuthority7", dwSubAuthority7, "pSid", pSid);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Pipes
HOOKDEF(BOOL, WINAPI, ConnectNamedPipe, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hNamedPipe,
	_Inout_opt_ LPOVERLAPPED lpOverlapped
) {
	BOOL ret;
	ret = Old_ConnectNamedPipe(hNamedPipe, lpOverlapped);
	LOQ_bool("misc", "pP", "hNamedPipe", hNamedPipe, "lpOverlapped", lpOverlapped);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Authorization
// REVIEW: 引数 Sid: 型 PSID は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, ConvertSidToStringSidW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ PSID Sid,
	_Out_ LPWSTR* StringSid
) {
	BOOL ret;
	ret = Old_ConvertSidToStringSidW(Sid, StringSid);
	LOQ_bool("misc", "pu", "Sid", Sid, "StringSid", StringSid);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Pipes
// REVIEW: 引数 lpName: 型 LPCTSTR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 lpSecurityAttributes: 型 LPSECURITY_ATTRIBUTES は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(HANDLE, WINAPI, CreateNamedPipe, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCTSTR lpName,
	_In_ DWORD dwOpenMode,
	_In_ DWORD dwPipeMode,
	_In_ DWORD nMaxInstances,
	_In_ DWORD nOutBufferSize,
	_In_ DWORD nInBufferSize,
	_In_ DWORD nDefaultTimeOut,
	_In_opt_ LPSECURITY_ATTRIBUTES lpSecurityAttributes
) {
	HANDLE ret;
	ret = Old_CreateNamedPipe(lpName, dwOpenMode, dwPipeMode, nMaxInstances, nOutBufferSize, nInBufferSize, nDefaultTimeOut, lpSecurityAttributes);
	LOQ_handle("misc", "piiiiiip", "lpName", lpName, "dwOpenMode", dwOpenMode, "dwPipeMode", dwPipeMode, "nMaxInstances", nMaxInstances, "nOutBufferSize", nOutBufferSize, "nInBufferSize", nInBufferSize, "nDefaultTimeOut", nDefaultTimeOut, "lpSecurityAttributes", lpSecurityAttributes);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Pipes
// REVIEW: 引数 lpSecurityAttributes: 型 LPSECURITY_ATTRIBUTES は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(HANDLE, WINAPI, CreateNamedPipeW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCWSTR lpName,
	_In_ DWORD dwOpenMode,
	_In_ DWORD dwPipeMode,
	_In_ DWORD nMaxInstances,
	_In_ DWORD nOutBufferSize,
	_In_ DWORD nInBufferSize,
	_In_ DWORD nDefaultTimeOut,
	_In_opt_ LPSECURITY_ATTRIBUTES lpSecurityAttributes
) {
	HANDLE ret;
	ret = Old_CreateNamedPipeW(lpName, dwOpenMode, dwPipeMode, nMaxInstances, nOutBufferSize, nInBufferSize, nDefaultTimeOut, lpSecurityAttributes);
	LOQ_handle("misc", "uiiiiiip", "lpName", lpName, "dwOpenMode", dwOpenMode, "dwPipeMode", dwPipeMode, "nMaxInstances", nMaxInstances, "nOutBufferSize", nOutBufferSize, "nInBufferSize", nInBufferSize, "nDefaultTimeOut", nDefaultTimeOut, "lpSecurityAttributes", lpSecurityAttributes);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Authorization
// REVIEW: 引数 WellKnownSidType: 型 WELL_KNOWN_SID_TYPE を i(int32)で仮記録。要確認
// REVIEW: 引数 DomainSid: 型 PSID は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, CreateWellKnownSid, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ WELL_KNOWN_SID_TYPE WellKnownSidType,
	_In_opt_ PSID DomainSid,
	_Out_opt_ PSID pSid,
	_Inout_ DWORD* cbSid
) {
	BOOL ret;
	ret = Old_CreateWellKnownSid(WellKnownSidType, DomainSid, pSid, cbSid);
	LOQ_bool("misc", "ipPI", "WellKnownSidType", WellKnownSidType, "DomainSid", DomainSid, "pSid", pSid, "cbSid", cbSid);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Authorization
// REVIEW: 引数 lpTokenAttributes: 型 LPSECURITY_ATTRIBUTES は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 ImpersonationLevel: 型 SECURITY_IMPERSONATION_LEVEL を i(int32)で仮記録。要確認
// REVIEW: 引数 TokenType: 型 TOKEN_TYPE を i(int32)で仮記録。要確認
HOOKDEF(BOOL, WINAPI, DuplicateTokenEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hExistingToken,
	_In_ DWORD dwDesiredAccess,
	_In_opt_ LPSECURITY_ATTRIBUTES lpTokenAttributes,
	_In_ SECURITY_IMPERSONATION_LEVEL ImpersonationLevel,
	_In_ TOKEN_TYPE TokenType,
	_Out_ PHANDLE phNewToken
) {
	BOOL ret;
	ret = Old_DuplicateTokenEx(hExistingToken, dwDesiredAccess, lpTokenAttributes, ImpersonationLevel, TokenType, phNewToken);
	LOQ_bool("misc", "pipiiP", "hExistingToken", hExistingToken, "dwDesiredAccess", dwDesiredAccess, "lpTokenAttributes", lpTokenAttributes, "ImpersonationLevel", ImpersonationLevel, "TokenType", TokenType, "phNewToken", phNewToken);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Authorization
// REVIEW: 引数 lpTokenAttributes: 型 LPSECURITY_ATTRIBUTES は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 ImpersonationLevel: 型 SECURITY_IMPERSONATION_LEVEL を i(int32)で仮記録。要確認
// REVIEW: 引数 TokenType: 型 TOKEN_TYPE を i(int32)で仮記録。要確認
HOOKDEF(BOOL, WINAPI, DuplicateTokenExW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hExistingToken,
	_In_ DWORD dwDesiredAccess,
	_In_opt_ LPSECURITY_ATTRIBUTES lpTokenAttributes,
	_In_ SECURITY_IMPERSONATION_LEVEL ImpersonationLevel,
	_In_ TOKEN_TYPE TokenType,
	_Out_ PHANDLE phNewToken
) {
	BOOL ret;
	ret = Old_DuplicateTokenExW(hExistingToken, dwDesiredAccess, lpTokenAttributes, ImpersonationLevel, TokenType, phNewToken);
	LOQ_bool("misc", "pipiiP", "hExistingToken", hExistingToken, "dwDesiredAccess", dwDesiredAccess, "lpTokenAttributes", lpTokenAttributes, "ImpersonationLevel", ImpersonationLevel, "TokenType", TokenType, "phNewToken", phNewToken);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 引数 pCalInfoEnumProcExEx: 型 CALINFO_ENUMPROCEXEX を i(int32)で仮記録。要確認
// REVIEW: 引数 Calendar: 型 CALID を i(int32)で仮記録。要確認
// REVIEW: 引数 CalType: 型 CALTYPE を i(int32)で仮記録。要確認
// REVIEW: 引数 lParam: 型 LPARAM は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, EnumCalendarInfoExEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ CALINFO_ENUMPROCEXEX pCalInfoEnumProcExEx,
	_In_opt_ LPCWSTR lpLocaleName,
	_In_ CALID Calendar,
	_In_opt_ LPCWSTR lpReserved,
	_In_ CALTYPE CalType,
	_In_ LPARAM lParam
) {
	BOOL ret;
	ret = Old_EnumCalendarInfoExEx(pCalInfoEnumProcExEx, lpLocaleName, Calendar, lpReserved, CalType, lParam);
	LOQ_bool("misc", "iuiuip", "pCalInfoEnumProcExEx", pCalInfoEnumProcExEx, "lpLocaleName", lpLocaleName, "Calendar", Calendar, "lpReserved", lpReserved, "CalType", CalType, "lParam", lParam);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 引数 lpTimeFmtEnumProcEx: 型 TIMEFMT_ENUMPROCEX を i(int32)で仮記録。要確認
// REVIEW: 引数 lParam: 型 LPARAM は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, EnumTimeFormatsEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ TIMEFMT_ENUMPROCEX lpTimeFmtEnumProcEx,
	_In_opt_ LPCWSTR lpLocaleName,
	_In_ DWORD dwFlags,
	_In_ LPARAM lParam
) {
	BOOL ret;
	ret = Old_EnumTimeFormatsEx(lpTimeFmtEnumProcEx, lpLocaleName, dwFlags, lParam);
	LOQ_bool("misc", "iuip", "lpTimeFmtEnumProcEx", lpTimeFmtEnumProcEx, "lpLocaleName", lpLocaleName, "dwFlags", dwFlags, "lParam", lParam);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:System Information Functions
// REVIEW: 戻り型 DWORD の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 lpSrc: 型 LPCTSTR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(DWORD, WINAPI, ExpandEnvironmentStrings, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCTSTR lpSrc,
	_Out_opt_ LPTSTR lpDst,
	_In_ DWORD nSize
) {
	DWORD ret;
	ret = Old_ExpandEnvironmentStrings(lpSrc, lpDst, nSize);
	LOQ_nonzero("misc", "pPi", "lpSrc", lpSrc, "lpDst", lpDst, "nSize", nSize);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:System Information Functions
// REVIEW: 戻り型 DWORD の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(DWORD, WINAPI, ExpandEnvironmentStringsW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCWSTR lpSrc,
	_Out_opt_ LPWSTR lpDst,
	_In_ DWORD nSize
) {
	DWORD ret;
	ret = Old_ExpandEnvironmentStringsW(lpSrc, lpDst, nSize);
	LOQ_nonzero("misc", "uui", "lpSrc", lpSrc, "lpDst", lpDst, "nSize", nSize);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 lpVersionInformation: 型 LPNLSVERSIONINFO は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 lpReserved: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
// REVIEW: 引数 sortHandle: 型 LPARAM は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(int, WINAPI, FindNLSStringEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPCWSTR lpLocaleName,
	_In_ DWORD dwFindNLSStringFlags,
	_In_ LPCWSTR lpStringSource,
	_In_ int cchSource,
	_In_ LPCWSTR lpStringValue,
	_In_ int cchValue,
	_Out_opt_ LPINT pcchFound,
	_In_opt_ LPNLSVERSIONINFO lpVersionInformation,
	_In_opt_ LPVOID lpReserved,
	_In_opt_ LPARAM sortHandle
) {
	int ret;
	ret = Old_FindNLSStringEx(lpLocaleName, dwFindNLSStringFlags, lpStringSource, cchSource, lpStringValue, cchValue, pcchFound, lpVersionInformation, lpReserved, sortHandle);
	LOQ_nonzero("misc", "uiuiuiIppp", "lpLocaleName", lpLocaleName, "dwFindNLSStringFlags", dwFindNLSStringFlags, "lpStringSource", lpStringSource, "cchSource", cchSource, "lpStringValue", lpStringValue, "cchValue", cchValue, "pcchFound", pcchFound, "lpVersionInformation", lpVersionInformation, "lpReserved", lpReserved, "sortHandle", sortHandle);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Authorization
// REVIEW: 引数 pSid: 型 PSID は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(PVOID, WINAPI, FreeSid, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ PSID pSid
) {
	PVOID ret;
	ret = Old_FreeSid(pSid);
	LOQ_nonnull("misc", "p", "pSid", pSid);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 Calendar: 型 CALID を i(int32)で仮記録。要確認
// REVIEW: 引数 CalType: 型 CALTYPE を i(int32)で仮記録。要確認
HOOKDEF(int, WINAPI, GetCalendarInfoEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPCWSTR lpLocaleName,
	_In_ CALID Calendar,
	_In_opt_ LPCWSTR lpReserved,
	_In_ CALTYPE CalType,
	_Out_opt_ LPWSTR lpCalData,
	_In_ int cchData,
	_Out_opt_ LPDWORD lpValue
) {
	int ret;
	ret = Old_GetCalendarInfoEx(lpLocaleName, Calendar, lpReserved, CalType, lpCalData, cchData, lpValue);
	LOQ_nonzero("misc", "uiuiuiI", "lpLocaleName", lpLocaleName, "Calendar", Calendar, "lpReserved", lpReserved, "CalType", CalType, "lpCalData", lpCalData, "cchData", cchData, "lpValue", lpValue);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Time
// REVIEW: 戻り型 DWORD の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(DWORD, WINAPI, GetDynamicTimeZoneInformation, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ PDYNAMIC_TIME_ZONE_INFORMATION pTimeZoneInformation
) {
	DWORD ret;
	ret = Old_GetDynamicTimeZoneInformation(pTimeZoneInformation);
	LOQ_nonzero("misc", "P", "pTimeZoneInformation", pTimeZoneInformation);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Authorization
// REVIEW: 引数 TokenInformationClass: 型 TOKEN_INFORMATION_CLASS を i(int32)で仮記録。要確認
// REVIEW: 引数 TokenInformation: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(BOOL, WINAPI, GetTokenInformationW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE TokenHandle,
	_In_ TOKEN_INFORMATION_CLASS TokenInformationClass,
	_Out_opt_ LPVOID TokenInformation,
	_In_ DWORD TokenInformationLength,
	_Out_ PDWORD ReturnLength
) {
	BOOL ret;
	ret = Old_GetTokenInformationW(TokenHandle, TokenInformationClass, TokenInformation, TokenInformationLength, ReturnLength);
	LOQ_bool("misc", "pipiI", "TokenHandle", TokenHandle, "TokenInformationClass", TokenInformationClass, "TokenInformation", TokenInformation, "TokenInformationLength", TokenInformationLength, "ReturnLength", ReturnLength);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(int, WINAPI, GetUserDefaultLocaleNameW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ LPWSTR lpLocaleName,
	_In_ int cchLocaleName
) {
	int ret;
	ret = Old_GetUserDefaultLocaleNameW(lpLocaleName, cchLocaleName);
	LOQ_nonzero("misc", "ui", "lpLocaleName", lpLocaleName, "cchLocaleName", cchLocaleName);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:System Information Functions
HOOKDEF(BOOL, WINAPI, GetUserName, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ LPTSTR lpBuffer,
	_Inout_ LPDWORD lpnSize
) {
	BOOL ret;
	ret = Old_GetUserName(lpBuffer, lpnSize);
	LOQ_bool("misc", "PI", "lpBuffer", lpBuffer, "lpnSize", lpnSize);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:System Information Functions
// REVIEW: 引数 NameFormat: 型 EXTENDED_NAME_FORMAT を i(int32)で仮記録。要確認
HOOKDEF(BOOLEAN, WINAPI, GetUserNameEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ EXTENDED_NAME_FORMAT NameFormat,
	_Out_ LPTSTR lpNameBuffer,
	_Inout_ PULONG lpnSize
) {
	BOOLEAN ret;
	ret = Old_GetUserNameEx(NameFormat, lpNameBuffer, lpnSize);
	LOQ_bool("misc", "iPI", "NameFormat", NameFormat, "lpNameBuffer", lpNameBuffer, "lpnSize", lpnSize);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:System Information Functions
// REVIEW: 引数 NameFormat: 型 EXTENDED_NAME_FORMAT を i(int32)で仮記録。要確認
HOOKDEF(BOOLEAN, WINAPI, GetUserNameExW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ EXTENDED_NAME_FORMAT NameFormat,
	_Out_ LPWSTR lpNameBuffer,
	_Inout_ PULONG lpnSize
) {
	BOOLEAN ret;
	ret = Old_GetUserNameExW(NameFormat, lpNameBuffer, lpnSize);
	LOQ_bool("misc", "iuI", "NameFormat", NameFormat, "lpNameBuffer", lpNameBuffer, "lpnSize", lpnSize);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Authorization
HOOKDEF(BOOL, WINAPI, InitializeAcl, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ PACL pAcl,
	_In_ DWORD nAclLength,
	_In_ DWORD dwAclRevision
) {
	BOOL ret;
	ret = Old_InitializeAcl(pAcl, nAclLength, dwAclRevision);
	LOQ_bool("misc", "Pii", "pAcl", pAcl, "nAclLength", nAclLength, "dwAclRevision", dwAclRevision);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Strings
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(int, WINAPI, LoadStringW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ HINSTANCE hInstance,
	_In_ UINT uID,
	_Out_ LPWSTR lpBuffer,
	_In_ int nBufferMax
) {
	int ret;
	ret = Old_LoadStringW(hInstance, uID, lpBuffer, nBufferMax);
	LOQ_nonzero("misc", "piui", "hInstance", hInstance, "uID", uID, "lpBuffer", lpBuffer, "nBufferMax", nBufferMax);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Memory Management
HOOKDEF(HLOCAL, WINAPI, LocalAllocW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ UINT uFlags,
	_In_ SIZE_T uBytes
) {
	HLOCAL ret;
	ret = Old_LocalAllocW(uFlags, uBytes);
	LOQ_nonnull("misc", "ii", "uFlags", uFlags, "uBytes", uBytes);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Memory Management
HOOKDEF(HLOCAL, WINAPI, LocalReAlloc, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HLOCAL hMem,
	_In_ SIZE_T uBytes,
	_In_ UINT uFlags
) {
	HLOCAL ret;
	ret = Old_LocalReAlloc(hMem, uBytes, uFlags);
	LOQ_nonnull("misc", "pii", "hMem", hMem, "uBytes", uBytes, "uFlags", uFlags);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Authorization
// REVIEW: 引数 lpSystemName: 型 LPCTSTR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 lpName: 型 LPCTSTR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, LookupPrivilegeValue, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPCTSTR lpSystemName,
	_In_ LPCTSTR lpName,
	_Out_ PLUID lpLuid
) {
	BOOL ret;
	ret = Old_LookupPrivilegeValue(lpSystemName, lpName, lpLuid);
	LOQ_bool("misc", "ppP", "lpSystemName", lpSystemName, "lpName", lpName, "lpLuid", lpLuid);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:System Information Functions
// REVIEW: 引数 SystemInformationClass: 型 SYSTEM_INFORMATION_CLASS を i(int32)で仮記録。要確認
// REVIEW: 引数 SystemInformation: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(NTSTATUS, WINAPI, NtQuerySystemInformationW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ SYSTEM_INFORMATION_CLASS SystemInformationClass,
	_Inout_ PVOID SystemInformation,
	_In_ ULONG SystemInformationLength,
	_Out_opt_ PULONG ReturnLength
) {
	NTSTATUS ret;
	ret = Old_NtQuerySystemInformationW(SystemInformationClass, SystemInformation, SystemInformationLength, ReturnLength);
	LOQ_ntstatus("misc", "ipiI", "SystemInformationClass", SystemInformationClass, "SystemInformation", SystemInformation, "SystemInformationLength", SystemInformationLength, "ReturnLength", ReturnLength);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(int, WINAPI, ResolveLocaleName, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPCWSTR lpNameToResolve,
	_Out_opt_ LPWSTR lpLocaleName,
	_In_ int cchLocaleName
) {
	int ret;
	ret = Old_ResolveLocaleName(lpNameToResolve, lpLocaleName, cchLocaleName);
	LOQ_nonzero("misc", "uui", "lpNameToResolve", lpNameToResolve, "lpLocaleName", lpLocaleName, "cchLocaleName", cchLocaleName);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:System Information Functions
// REVIEW: 引数 lpName: 型 LPCTSTR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 lpValue: 型 LPCTSTR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, SetEnvironmentVariable, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCTSTR lpName,
	_In_opt_ LPCTSTR lpValue
) {
	BOOL ret;
	ret = Old_SetEnvironmentVariable(lpName, lpValue);
	LOQ_bool("misc", "pp", "lpName", lpName, "lpValue", lpValue);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Conversion and Manipulation
// REVIEW: 戻り型 UINT の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(UINT, WINAPI, SysStringByteLen, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ BSTR bstr
) {
	UINT ret;
	ret = Old_SysStringByteLen(bstr);
	LOQ_nonzero("misc", "u", "bstr", bstr);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Unicode and Character Set
HOOKDEF(BOOL, WINAPI, TranslateCharsetInfo, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Inout_ DWORD FAR* lpSrc,
	_Out_ LPCHARSETINFO lpCs,
	_In_ DWORD dwFlags
) {
	BOOL ret;
	ret = Old_TranslateCharsetInfo(lpSrc, lpCs, dwFlags);
	LOQ_bool("misc", "PPi", "lpSrc", lpSrc, "lpCs", lpCs, "dwFlags", dwFlags);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Unicode and Character Set
HOOKDEF(BOOL, WINAPI, TranslateCharsetInfoW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Inout_ DWORD FAR* lpSrc,
	_Out_ LPCHARSETINFO lpCs,
	_In_ DWORD dwFlags
) {
	BOOL ret;
	ret = Old_TranslateCharsetInfoW(lpSrc, lpCs, dwFlags);
	LOQ_bool("misc", "PPi", "lpSrc", lpSrc, "lpCs", lpCs, "dwFlags", dwFlags);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Menus
// REVIEW: 戻り型 DWORD の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(DWORD, WINAPI, VerLanguageName, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD wLang,
	_Out_ LPSTR szLang,
	_In_ DWORD cchLang
) {
	DWORD ret;
	ret = Old_VerLanguageName(wLang, szLang, cchLang);
	LOQ_nonzero("misc", "isi", "wLang", wLang, "szLang", szLang, "cchLang", cchLang);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Menus
// REVIEW: 戻り型 DWORD の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(DWORD, WINAPI, VerLanguageNameW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD wLang,
	_Out_ LPSTR szLang,
	_In_ DWORD cchLang
) {
	DWORD ret;
	ret = Old_VerLanguageNameW(wLang, szLang, cchLang);
	LOQ_nonzero("misc", "isi", "wLang", wLang, "szLang", szLang, "cchLang", cchLang);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Handle and Objects
HOOKDEF(BOOL, WINAPI, CloseHandle, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hObject
) {
	BOOL ret;
	ret = Old_CloseHandle(hObject);
	LOQ_bool("misc", "p", "hObject", hObject);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Pipes
// REVIEW: 引数 lpPipeAttributes: 型 LPSECURITY_ATTRIBUTES は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, CreatePipe, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ PHANDLE hReadPipe,
	_Out_ PHANDLE hWritePipe,
	_In_opt_ LPSECURITY_ATTRIBUTES lpPipeAttributes,
	_In_ DWORD nSize
) {
	BOOL ret;
	ret = Old_CreatePipe(hReadPipe, hWritePipe, lpPipeAttributes, nSize);
	// [7.5] ② 固定サイズ構造体: desc どおり SECURITY_ATTRIBUTES。引数型が通っている=定義済み。
	//       bInheritHandle(子プロセスへ継承するか)が読めるのが要点。
	//       ※ 容量候補として出た Size(=1024) はパイプのバッファサイズで構造体長ではない。
	LOQ_bool("misc", "PPbi", "hReadPipe", hReadPipe, "hWritePipe", hWritePipe, "lpPipeAttributes", sizeof(SECURITY_ATTRIBUTES), lpPipeAttributes, "nSize", nSize);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 引数 lpLocaleEnumProcEx: 型 LOCALE_ENUMPROCEX を i(int32)で仮記録。要確認
// REVIEW: 引数 lParam: 型 LPARAM は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 lpReserved: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(BOOL, WINAPI, EnumSystemLocalesEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LOCALE_ENUMPROCEX lpLocaleEnumProcEx,
	_In_ DWORD dwFlags,
	_In_ LPARAM lParam,
	_In_opt_ LPVOID lpReserved
) {
	BOOL ret;
	ret = Old_EnumSystemLocalesEx(lpLocaleEnumProcEx, dwFlags, lParam, lpReserved);
	LOQ_bool("misc", "iipp", "lpLocaleEnumProcEx", lpLocaleEnumProcEx, "dwFlags", dwFlags, "lParam", lParam, "lpReserved", lpReserved);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 引数 lpLocaleEnumProc: 型 LOCALE_ENUMPROC を i(int32)で仮記録。要確認
HOOKDEF(BOOL, WINAPI, EnumSystemLocalesW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LOCALE_ENUMPROC lpLocaleEnumProc,
	_In_ DWORD dwFlags
) {
	BOOL ret;
	ret = Old_EnumSystemLocalesW(lpLocaleEnumProc, dwFlags);
	LOQ_bool("misc", "ii", "lpLocaleEnumProc", lpLocaleEnumProc, "dwFlags", dwFlags);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Authentication
// REVIEW: 戻り型 SECURITY_STATUS の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 pvContextBuffer: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(SECURITY_STATUS, WINAPI, FreeContextBuffer, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ PVOID pvContextBuffer
) {
	SECURITY_STATUS ret;
	ret = Old_FreeContextBuffer(pvContextBuffer);
	LOQ_nonzero("misc", "p", "pvContextBuffer", pvContextBuffer);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 UINT の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(UINT, WINAPI, GetACP, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	void
) {
	UINT ret;
	ret = Old_GetACP();
	LOQ_nonzero("misc", "");
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
HOOKDEF(BOOL, WINAPI, GetCPInfo, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ UINT CodePage,
	_Out_ LPCPINFO lpCPInfo
) {
	BOOL ret;
	ret = Old_GetCPInfo(CodePage, lpCPInfo);
	// [7.5] ② 固定サイズ構造体: CPINFO は引数型 LPCPINFO が通っている=ビルドで定義済み。
	//       sizeof を長さにバイトダンプ(MaxCharSize/DefaultChar/LeadByte が読める)。
	LOQ_bool("misc", "ib", "CodePage", CodePage, "lpCPInfo", sizeof(CPINFO), lpCPInfo);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Directory Management
// REVIEW: 戻り型 DWORD の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(DWORD, WINAPI, GetCurrentDirectoryW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD nBufferLength,
	_Out_ LPWSTR lpBuffer
) {
	DWORD ret;
	ret = Old_GetCurrentDirectoryW(nBufferLength, lpBuffer);
	LOQ_nonzero("misc", "iu", "nBufferLength", nBufferLength, "lpBuffer", lpBuffer);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 lpDate: 型 const SYSTEMTIME* は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(int, WINAPI, GetDateFormatEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPCWSTR lpLocaleName,
	_In_ DWORD dwFlags,
	_In_opt_ const SYSTEMTIME* lpDate,
	_In_opt_ LPCWSTR lpFormat,
	_Out_opt_ LPWSTR lpDateStr,
	_In_ int cchDate,
	_In_opt_ LPCWSTR lpCalendar
) {
	int ret;
	ret = Old_GetDateFormatEx(lpLocaleName, dwFlags, lpDate, lpFormat, lpDateStr, cchDate, lpCalendar);
	LOQ_nonzero("misc", "uipuuiu", "lpLocaleName", lpLocaleName, "dwFlags", dwFlags, "lpDate", lpDate, "lpFormat", lpFormat, "lpDateStr", lpDateStr, "cchDate", cchDate, "lpCalendar", lpCalendar);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 Locale: 型 LCID を i(int32)で仮記録。要確認
// REVIEW: 引数 lpDate: 型 const SYSTEMTIME* は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(int, WINAPI, GetDateFormatW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LCID Locale,
	_In_ DWORD dwFlags,
	_In_opt_ const SYSTEMTIME* lpDate,
	_In_opt_ LPCWSTR lpFormat,
	_Out_opt_ LPWSTR lpDateStr,
	_In_ int cchDate
) {
	int ret;
	ret = Old_GetDateFormatW(Locale, dwFlags, lpDate, lpFormat, lpDateStr, cchDate);
	LOQ_nonzero("misc", "iipuui", "Locale", Locale, "dwFlags", dwFlags, "lpDate", lpDate, "lpFormat", lpFormat, "lpDateStr", lpDateStr, "cchDate", cchDate);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:System Information Functions
HOOKDEF(LPWSTR, WINAPI, GetEnvironmentStringsW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	void
) {
	LPWSTR ret;
	ret = Old_GetEnvironmentStringsW();
	LOQ_nonnull("misc", "");
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 LCType: 型 LCTYPE を i(int32)で仮記録。要確認
HOOKDEF(int, WINAPI, GetLocaleInfoEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPCWSTR lpLocaleName,
	_In_ LCTYPE LCType,
	_Out_opt_ LPWSTR lpLCData,
	_In_ int cchData
) {
	int ret;
	ret = Old_GetLocaleInfoEx(lpLocaleName, LCType, lpLCData, cchData);
	LOQ_nonzero("misc", "uiui", "lpLocaleName", lpLocaleName, "LCType", LCType, "lpLCData", lpLCData, "cchData", cchData);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 Locale: 型 LCID を i(int32)で仮記録。要確認
// REVIEW: 引数 LCType: 型 LCTYPE を i(int32)で仮記録。要確認
HOOKDEF(int, WINAPI, GetLocaleInfoW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LCID Locale,
	_In_ LCTYPE LCType,
	_Out_opt_ LPWSTR lpLCData,
	_In_ int cchData
) {
	int ret;
	ret = Old_GetLocaleInfoW(Locale, LCType, lpLCData, cchData);
	LOQ_nonzero("misc", "iiui", "Locale", Locale, "LCType", LCType, "lpLCData", lpLCData, "cchData", cchData);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 UINT の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(UINT, WINAPI, GetOEMCP, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	void
) {
	UINT ret;
	ret = Old_GetOEMCP();
	LOQ_nonzero("misc", "");
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
HOOKDEF(BOOL, WINAPI, GetStringTypeW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD dwInfoType,
	_In_ LPCWSTR lpSrcStr,
	_In_ int cchSrc,
	_Out_ LPWORD lpCharType
) {
	BOOL ret;
	ret = Old_GetStringTypeW(dwInfoType, lpSrcStr, cchSrc, lpCharType);
	LOQ_bool("misc", "iuiI", "dwInfoType", dwInfoType, "lpSrcStr", lpSrcStr, "cchSrc", cchSrc, "lpCharType", lpCharType);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 lpTime: 型 const SYSTEMTIME* は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(int, WINAPI, GetTimeFormatEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPCWSTR lpLocaleName,
	_In_ DWORD dwFlags,
	_In_opt_ const SYSTEMTIME* lpTime,
	_In_opt_ LPCWSTR lpFormat,
	_Out_opt_ LPWSTR lpTimeStr,
	_In_ int cchTime
) {
	int ret;
	ret = Old_GetTimeFormatEx(lpLocaleName, dwFlags, lpTime, lpFormat, lpTimeStr, cchTime);
	LOQ_nonzero("misc", "uipuui", "lpLocaleName", lpLocaleName, "dwFlags", dwFlags, "lpTime", lpTime, "lpFormat", lpFormat, "lpTimeStr", lpTimeStr, "cchTime", cchTime);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 Locale: 型 LCID を i(int32)で仮記録。要確認
// REVIEW: 引数 lpTime: 型 const SYSTEMTIME* は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(int, WINAPI, GetTimeFormatW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LCID Locale,
	_In_ DWORD dwFlags,
	_In_opt_ const SYSTEMTIME* lpTime,
	_In_opt_ LPCWSTR lpFormat,
	_Out_opt_ LPWSTR lpTimeStr,
	_In_ int cchTime
) {
	int ret;
	ret = Old_GetTimeFormatW(Locale, dwFlags, lpTime, lpFormat, lpTimeStr, cchTime);
	LOQ_nonzero("misc", "iipuui", "Locale", Locale, "dwFlags", dwFlags, "lpTime", lpTime, "lpFormat", lpFormat, "lpTimeStr", lpTimeStr, "cchTime", cchTime);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Time
// REVIEW: 戻り型 DWORD の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(DWORD, WINAPI, GetTimeZoneInformation, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ LPTIME_ZONE_INFORMATION lpTimeZoneInformation
) {
	DWORD ret;
	ret = Old_GetTimeZoneInformation(lpTimeZoneInformation);
	// [7.5] ② 固定サイズ構造体: TIME_ZONE_INFORMATION は定義済み(引数型が通っている)。
	//       Bias/StandardName/DaylightName を含む 172 バイトをダンプ。
	LOQ_nonzero("misc", "b", "lpTimeZoneInformation", sizeof(TIME_ZONE_INFORMATION), lpTimeZoneInformation);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Authorization
// REVIEW: 引数 TokenInformationClass: 型 TOKEN_INFORMATION_CLASS を i(int32)で仮記録。要確認
// REVIEW: 引数 TokenInformation: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(BOOL, WINAPI, GetTokenInformation, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE TokenHandle,
	_In_ TOKEN_INFORMATION_CLASS TokenInformationClass,
	_Out_opt_ LPVOID TokenInformation,
	_In_ DWORD TokenInformationLength,
	_Out_ PDWORD ReturnLength
) {
	BOOL ret;
	ret = Old_GetTokenInformation(TokenHandle, TokenInformationClass, TokenInformation, TokenInformationLength, ReturnLength);
	// [可読性7.5] TokenInformation は ⑤出力バッファ(desc: "a buffer the function fills with the
	// requested information")。本検体(low_integrity_process_ratio_checker)は
	// TokenIntegrityLevel を読んで完全性レベルを判定するので、**この中身が回避ロジックの核心**。
	// 長さは実書込長 *ReturnLength を容量 TokenInformationLength で上限クリップする。
	// 戻り値は BOOL(観測値 0/1)で長さではないため check_readability の提案
	// "(size_t)(ret < TokenInformationLength ? ret : TokenInformationLength)" は誤り。
	// GetTokenInformation は「まず NULL/0 で必要サイズを問い合わせる」呼び方が定石で、その回は
	// ret=FALSE・TokenInformation=NULL になる。ret と NULL を見て 0 バイトにするので安全。
	LOQ_bool("misc", "pibiI", "TokenHandle", TokenHandle, "TokenInformationClass", TokenInformationClass, "TokenInformation", (size_t)(ret && TokenInformation && ReturnLength ? (*ReturnLength < TokenInformationLength ? *ReturnLength : TokenInformationLength) : 0), TokenInformation, "TokenInformationLength", TokenInformationLength, "ReturnLength", ReturnLength);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(int, WINAPI, GetUserDefaultLocaleName, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ LPWSTR lpLocaleName,
	_In_ int cchLocaleName
) {
	int ret;
	ret = Old_GetUserDefaultLocaleName(lpLocaleName, cchLocaleName);
	LOQ_nonzero("misc", "ui", "lpLocaleName", lpLocaleName, "cchLocaleName", cchLocaleName);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Memory Management
HOOKDEF(LPVOID, WINAPI, HeapAlloc, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hHeap,
	_In_ DWORD dwFlags,
	_In_ SIZE_T dwBytes
) {
	LPVOID ret;
	ret = Old_HeapAlloc(hHeap, dwFlags, dwBytes);
	LOQ_nonnull("misc", "pii", "hHeap", hHeap, "dwFlags", dwFlags, "dwBytes", dwBytes);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Memory Management
// REVIEW: 引数 lpMem: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(BOOL, WINAPI, HeapFree, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hHeap,
	_In_ DWORD dwFlags,
	_In_ LPVOID lpMem
) {
	BOOL ret;
	ret = Old_HeapFree(hHeap, dwFlags, lpMem);
	LOQ_bool("misc", "pip", "hHeap", hHeap, "dwFlags", dwFlags, "lpMem", lpMem);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Memory Management
// REVIEW: 引数 lpMem: 入力バッファとして dwBytes バイト分を内容ログ('b')。dwBytes が実データ長でない/出力用バッファなら 'p'(アドレスのみ)へ戻すこと
HOOKDEF(LPVOID, WINAPI, HeapReAlloc, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hHeap,
	_In_ DWORD dwFlags,
	_In_ LPVOID lpMem,
	_In_ SIZE_T dwBytes
) {
	LPVOID ret;
	ret = Old_HeapReAlloc(hHeap, dwFlags, lpMem, dwBytes);
	LOQ_nonnull("misc", "pibi", "hHeap", hHeap, "dwFlags", dwFlags, "lpMem", (size_t)dwBytes, lpMem, "dwBytes", dwBytes);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Memory Management
// REVIEW: 戻り型 SIZE_T の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 lpMem: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(SIZE_T, WINAPI, HeapSize, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hHeap,
	_In_ DWORD dwFlags,
	_In_ LPCVOID lpMem
) {
	SIZE_T ret;
	ret = Old_HeapSize(hHeap, dwFlags, lpMem);
	LOQ_nonzero("misc", "pip", "hHeap", hHeap, "dwFlags", dwFlags, "lpMem", lpMem);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
HOOKDEF(BOOL, WINAPI, IsValidCodePage, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ UINT CodePage
) {
	BOOL ret;
	ret = Old_IsValidCodePage(CodePage);
	LOQ_bool("misc", "i", "CodePage", CodePage);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 引数 Locale: 型 LCID を i(int32)で仮記録。要確認
HOOKDEF(BOOL, WINAPI, IsValidLocale, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LCID Locale,
	_In_ DWORD dwFlags
) {
	BOOL ret;
	ret = Old_IsValidLocale(Locale, dwFlags);
	LOQ_bool("misc", "ii", "Locale", Locale, "dwFlags", dwFlags);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
HOOKDEF(BOOL, WINAPI, IsValidLocaleName, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCWSTR lpLocaleName
) {
	BOOL ret;
	ret = Old_IsValidLocaleName(lpLocaleName);
	LOQ_bool("misc", "u", "lpLocaleName", lpLocaleName);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 Locale: 型 LCID を i(int32)で仮記録。要確認
HOOKDEF(int, WINAPI, LCIDToLocaleName, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LCID Locale,
	_Out_opt_ LPWSTR lpName,
	_In_ int cchName,
	_In_ DWORD dwFlags
) {
	int ret;
	ret = Old_LCIDToLocaleName(Locale, lpName, cchName, dwFlags);
	LOQ_nonzero("misc", "iuii", "Locale", Locale, "lpName", lpName, "cchName", cchName, "dwFlags", dwFlags);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 lpVersionInformation: 型 LPNLSVERSIONINFO は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 lpReserved: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
// REVIEW: 引数 sortHandle: 型 LPARAM は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(int, WINAPI, LCMapStringEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPCWSTR lpLocaleName,
	_In_ DWORD dwMapFlags,
	_In_ LPCWSTR lpSrcStr,
	_In_ int cchSrc,
	_Out_opt_ LPWSTR lpDestStr,
	_In_ int cchDest,
	_In_opt_ LPNLSVERSIONINFO lpVersionInformation,
	_In_opt_ LPVOID lpReserved,
	_In_opt_ LPARAM sortHandle
) {
	int ret;
	ret = Old_LCMapStringEx(lpLocaleName, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest, lpVersionInformation, lpReserved, sortHandle);
	LOQ_nonzero("misc", "uiuiuippp", "lpLocaleName", lpLocaleName, "dwMapFlags", dwMapFlags, "lpSrcStr", lpSrcStr, "cchSrc", cchSrc, "lpDestStr", lpDestStr, "cchDest", cchDest, "lpVersionInformation", lpVersionInformation, "lpReserved", lpReserved, "sortHandle", sortHandle);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 Locale: 型 LCID を i(int32)で仮記録。要確認
HOOKDEF(int, WINAPI, LCMapStringW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LCID Locale,
	_In_ DWORD dwMapFlags,
	_In_ LPCWSTR lpSrcStr,
	_In_ int cchSrc,
	_Out_opt_ LPWSTR lpDestStr,
	_In_ int cchDest
) {
	int ret;
	ret = Old_LCMapStringW(Locale, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest);
	LOQ_nonzero("misc", "iiuiui", "Locale", Locale, "dwMapFlags", dwMapFlags, "lpSrcStr", lpSrcStr, "cchSrc", cchSrc, "lpDestStr", lpDestStr, "cchDest", cchDest);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 LCID の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(LCID, WINAPI, LocaleNameToLCID, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCWSTR lpName,
	_In_ DWORD dwFlags
) {
	LCID ret;
	ret = Old_LocaleNameToLCID(lpName, dwFlags);
	LOQ_nonzero("misc", "ui", "lpName", lpName, "dwFlags", dwFlags);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Time
HOOKDEF(BOOL, WINAPI, QueryPerformanceCounter, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ LARGE_INTEGER* lpPerformanceCount
) {
	BOOL ret;
	ret = Old_QueryPerformanceCounter(lpPerformanceCount);
	LOQ_bool("misc", "X", "lpPerformanceCount", lpPerformanceCount);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Time
HOOKDEF(BOOL, WINAPI, QueryPerformanceFrequency, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ LARGE_INTEGER* lpFrequency
) {
	BOOL ret;
	ret = Old_QueryPerformanceFrequency(lpFrequency);
	LOQ_bool("misc", "X", "lpFrequency", lpFrequency);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Time
HOOKDEF(VOID, WINAPI, QueryUnbiasedInterruptTime, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ PULONGLONG lpUnbiasedInterruptTime
) {
	ULONG_PTR ret = 0; (void)ret;  // void 関数: LOQ 用ダミー
	Old_QueryUnbiasedInterruptTime(lpUnbiasedInterruptTime);
	LOQ_void("misc", "I", "lpUnbiasedInterruptTime", lpUnbiasedInterruptTime);
}

// -> hook_misc.c に追加 | category="misc" | winapi:Structured Exception Handling
HOOKDEF(void, WINAPI, RaiseException, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD dwExceptionCode,
	_In_ DWORD dwExceptionFlags,
	_In_ DWORD nNumberOfArguments,
	_In_ const ULONG_PTR* lpArguments
) {
	ULONG_PTR ret = 0; (void)ret;  // void 関数: LOQ 用ダミー
	Old_RaiseException(dwExceptionCode, dwExceptionFlags, nNumberOfArguments, lpArguments);
	LOQ_void("misc", "iiiI", "dwExceptionCode", dwExceptionCode, "dwExceptionFlags", dwExceptionFlags, "nNumberOfArguments", nNumberOfArguments, "lpArguments", lpArguments);
}

// -> hook_misc.c に追加 | category="misc" | winapi:Error Handling
HOOKDEF(PVOID, WINAPI, RtlLookupFunctionEntry, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ ULONGLONG ControlPc,
	_Out_ PULONGLONG ImageBase,
	_Out_ PULONGLONG TargetGp
) {
	PVOID ret;
	ret = Old_RtlLookupFunctionEntry(ControlPc, ImageBase, TargetGp);
	LOQ_nonnull("misc", "iII", "ControlPc", ControlPc, "ImageBase", ImageBase, "TargetGp", TargetGp);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Error Handling
// REVIEW: 引数 TargetFrame: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
// REVIEW: 引数 TargetIp: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
// REVIEW: 引数 ExceptionRecord: 型 PEXCEPTION_RECORD は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 ReturnValue: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(void, WINAPI, RtlUnwind, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ PVOID TargetFrame,
	_In_opt_ PVOID TargetIp,
	_In_opt_ PEXCEPTION_RECORD ExceptionRecord,
	_In_ PVOID ReturnValue
) {
	ULONG_PTR ret = 0; (void)ret;  // void 関数: LOQ 用ダミー
	Old_RtlUnwind(TargetFrame, TargetIp, ExceptionRecord, ReturnValue);
	LOQ_void("misc", "pppp", "TargetFrame", TargetFrame, "TargetIp", TargetIp, "ExceptionRecord", ExceptionRecord, "ReturnValue", ReturnValue);
}

// -> hook_misc.c に追加 | category="misc" | winapi:System Information Functions
HOOKDEF(BOOL, WINAPI, SetEnvironmentVariableW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCWSTR lpName,
	_In_opt_ LPCWSTR lpValue
) {
	BOOL ret;
	ret = Old_SetEnvironmentVariableW(lpName, lpValue);
	LOQ_bool("misc", "uu", "lpName", lpName, "lpValue", lpValue);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Error Handling
HOOKDEF(void, WINAPI, SetLastError, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD dwErrCode
) {
	ULONG_PTR ret = 0; (void)ret;  // void 関数: LOQ 用ダミー
	Old_SetLastError(dwErrCode);
	LOQ_void("misc", "i", "dwErrCode", dwErrCode);
}

// -> hook_misc.c に追加 | category="misc" | winapi:Authentication
HOOKDEF(NTSTATUS, WINAPI, SpUserModeInitialize, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ ULONG LsaVersion,
	_Out_ PULONG PackageVersion,
	_Out_ PVOID* ppTables,
	_Out_ PULONG pcTables
) {
	NTSTATUS ret;
	ret = Old_SpUserModeInitialize(LsaVersion, PackageVersion, ppTables, pcTables);
	LOQ_ntstatus("misc", "iIPI", "LsaVersion", LsaVersion, "PackageVersion", PackageVersion, "ppTables", ppTables, "pcTables", pcTables);
	return ret;
}

// -> hook_misc.c に追加 | category="misc" | winapi:Memory Management
// REVIEW: 引数 lpAddress: 入力バッファとして dwSize バイト分を内容ログ('b')。dwSize が実データ長でない/出力用バッファなら 'p'(アドレスのみ)へ戻すこと
HOOKDEF(BOOL, WINAPI, VirtualProtect, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPVOID lpAddress,
	_In_ SIZE_T dwSize,
	_In_ DWORD flNewProtect,
	_Out_ PDWORD lpflOldProtect
) {
	BOOL ret;
	ret = Old_VirtualProtect(lpAddress, dwSize, flNewProtect, lpflOldProtect);
	LOQ_bool("misc", "biiI", "lpAddress", (size_t)dwSize, lpAddress, "dwSize", dwSize, "flNewProtect", flNewProtect, "lpflOldProtect", lpflOldProtect);
	return ret;
}
/* >>> AUTOHOOK_pa_alk_004_baseboard_info_checker_rewrites_8 END <<< */

