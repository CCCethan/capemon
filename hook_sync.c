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


HOOKDEF(NTSTATUS, WINAPI, NtCreateMutant,
	__out	   PHANDLE MutantHandle,
	__in		ACCESS_MASK DesiredAccess,
	__in_opt	POBJECT_ATTRIBUTES ObjectAttributes,
	__in		BOOLEAN InitialOwner
) {
	NTSTATUS ret = Old_NtCreateMutant(MutantHandle, DesiredAccess,
		ObjectAttributes, InitialOwner);
	LOQ_ntstatus("synchronization", "Poi", "Handle", MutantHandle,
		"MutexName", unistr_from_objattr(ObjectAttributes),
		"InitialOwner", InitialOwner);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtOpenMutant,
	__out	   PHANDLE MutantHandle,
	__in		ACCESS_MASK DesiredAccess,
	__in		POBJECT_ATTRIBUTES ObjectAttributes
) {
	NTSTATUS ret = Old_NtOpenMutant(MutantHandle, DesiredAccess,
		ObjectAttributes);
	LOQ_ntstatus("synchronization", "Po", "Handle", MutantHandle,
		"MutexName", unistr_from_objattr(ObjectAttributes));
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtReleaseMutant,
	__in		HANDLE MutantHandle,
	__out_opt   PLONG PreviousCount
) {
	NTSTATUS ret = Old_NtReleaseMutant(MutantHandle, PreviousCount);
	LOQ_ntstatus("synchronization", "h", "Handle", MutantHandle);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtCreateEvent,
	__out		PHANDLE EventHandle,
	__in		ACCESS_MASK DesiredAccess,
	__in_opt	POBJECT_ATTRIBUTES ObjectAttributes,
	__in		DWORD EventType,
	__in		BOOLEAN InitialState
) {
	NTSTATUS ret = Old_NtCreateEvent(EventHandle, DesiredAccess,
		ObjectAttributes, EventType, InitialState);
	UNICODE_STRING *eventname = unistr_from_objattr(ObjectAttributes);
	if (eventname && eventname->Length) {
		LOQ_ntstatus("synchronization", "Poii", "Handle", EventHandle,
			"EventName", eventname, "EventType", EventType, "InitialState", InitialState);
	}
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtOpenEvent,
	__out		PHANDLE EventHandle,
	__in		ACCESS_MASK DesiredAccess,
	__in		POBJECT_ATTRIBUTES ObjectAttributes
) {
	NTSTATUS ret = Old_NtOpenEvent(EventHandle, DesiredAccess,
		ObjectAttributes);
	LOQ_ntstatus("synchronization", "Po", "Handle", EventHandle,
		"EventName", unistr_from_objattr(ObjectAttributes));
	return ret;

}

HOOKDEF(NTSTATUS, WINAPI, NtCreateNamedPipeFile,
	OUT		PHANDLE NamedPipeFileHandle,
	IN		ACCESS_MASK DesiredAccess,
	IN		POBJECT_ATTRIBUTES ObjectAttributes,
	OUT		PIO_STATUS_BLOCK IoStatusBlock,
	IN		ULONG ShareAccess,
	IN		ULONG CreateDisposition,
	IN		ULONG CreateOptions,
	IN		ULONG NamedPipeType,
	IN		ULONG ReadMode,
	IN		ULONG CompletionMode,
	IN		ULONG MaxInstances,
	IN		ULONG InBufferSize,
	IN		ULONG OutBufferSize,
	IN		PLARGE_INTEGER DefaultTimeOut
) {
	NTSTATUS ret = Old_NtCreateNamedPipeFile(NamedPipeFileHandle,
		DesiredAccess, ObjectAttributes, IoStatusBlock, ShareAccess,
		CreateDisposition, CreateOptions, NamedPipeType, ReadMode,
		CompletionMode, MaxInstances, InBufferSize, OutBufferSize,
		DefaultTimeOut);
	LOQ_ntstatus("synchronization", "PhOi", "NamedPipeHandle", NamedPipeFileHandle,
		"DesiredAccess", DesiredAccess, "PipeName", ObjectAttributes,
		"ShareAccess", ShareAccess);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtAddAtom,
	IN	PWCHAR AtomName,
	IN	ULONG	AtomNameLength,
	OUT PRTL_ATOM Atom
) {
	NTSTATUS ret = Old_NtAddAtom(AtomName, AtomNameLength, Atom);
	LOQ_ntstatus("synchronization", "uh", "AtomName", AtomName, "Atom", *Atom);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtDeleteAtom,
	IN RTL_ATOM Atom
) {
	NTSTATUS ret = Old_NtDeleteAtom(Atom);
	LOQ_ntstatus("synchronization", "h", "Atom", Atom);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtFindAtom,
	IN	PWCHAR AtomName,
	IN	ULONG AtomNameLength,
	OUT PRTL_ATOM Atom OPTIONAL
) {
	ENSURE_RTL_ATOM(Atom);
	NTSTATUS ret = Old_NtFindAtom(AtomName, AtomNameLength, Atom);
	LOQ_ntstatus("synchronization", "uh", "AtomName", AtomName, "Atom", *Atom);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtAddAtomEx,
	IN	PWCHAR AtomName,
	IN	ULONG	AtomNameLength,
	OUT PRTL_ATOM Atom,
	IN	PVOID	Unknown
) {
	NTSTATUS ret = Old_NtAddAtomEx(AtomName, AtomNameLength, Atom, Unknown);
	LOQ_ntstatus("synchronization", "uh", "AtomName", AtomName, "Atom", *Atom);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtQueryInformationAtom,
	IN	RTL_ATOM Atom,
	IN	ATOM_INFORMATION_CLASS AtomInformationClass,
	OUT PVOID AtomInformation,
	IN  ULONG AtomInformationLength,
	OUT PULONG ReturnLength OPTIONAL
) {
	WCHAR* AtomName;
	ULONG AtomNameLength;
	
	NTSTATUS ret = Old_NtQueryInformationAtom(Atom, AtomInformationClass, AtomInformation, AtomInformationLength, ReturnLength);
	
	if (NT_SUCCESS(ret) && AtomInformationClass == AtomBasicInformation)
	{
		AtomNameLength = (ULONG)((PATOM_BASIC_INFORMATION)AtomInformation)->NameLength;
		AtomName = ((PATOM_BASIC_INFORMATION)AtomInformation)->Name;
		LOQ_ntstatus("synchronization", "bih", "AtomName", AtomNameLength, AtomName, "Size", AtomNameLength, "Atom", Atom);
	}
	else
		LOQ_ntstatus("synchronization", "h", "Atom", Atom);
	
	return ret;
}

/* >>> AUTOHOOK_pa_alk_004_baseboard_info_checker_rewrites_8 BEGIN <<< */
// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
// REVIEW: 引数 RequiredSid: 型 PSID は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, AddSIDToBoundaryDescriptor, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Inout_ HANDLE* BoundaryDescriptor,
	_In_ PSID RequiredSid
) {
	BOOL ret;
	ret = Old_AddSIDToBoundaryDescriptor(BoundaryDescriptor, RequiredSid);
	LOQ_bool("sync", "pp", "BoundaryDescriptor", BoundaryDescriptor, "RequiredSid", RequiredSid);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
HOOKDEF(HANDLE, WINAPI, CreateBoundaryDescriptorW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCWSTR Name,
	_In_ ULONG Flags
) {
	HANDLE ret;
	ret = Old_CreateBoundaryDescriptorW(Name, Flags);
	LOQ_handle("sync", "ui", "Name", Name, "Flags", Flags);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
// REVIEW: 引数 lpEventAttributes: 型 LPSECURITY_ATTRIBUTES は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 lpName: 型 LPCTSTR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(HANDLE, WINAPI, CreateEvent, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPSECURITY_ATTRIBUTES lpEventAttributes,
	_In_ BOOL bManualReset,
	_In_ BOOL bInitialState,
	_In_opt_ LPCTSTR lpName
) {
	HANDLE ret;
	ret = Old_CreateEvent(lpEventAttributes, bManualReset, bInitialState, lpName);
	LOQ_handle("sync", "piip", "lpEventAttributes", lpEventAttributes, "bManualReset", bManualReset, "bInitialState", bInitialState, "lpName", lpName);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
// REVIEW: 引数 lpPrivateNamespaceAttributes: 型 LPSECURITY_ATTRIBUTES は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 lpBoundaryDescriptor: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(HANDLE, WINAPI, CreatePrivateNamespaceW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPSECURITY_ATTRIBUTES lpPrivateNamespaceAttributes,
	_In_ LPVOID lpBoundaryDescriptor,
	_In_ LPCWSTR lpAliasPrefix
) {
	HANDLE ret;
	ret = Old_CreatePrivateNamespaceW(lpPrivateNamespaceAttributes, lpBoundaryDescriptor, lpAliasPrefix);
	LOQ_handle("sync", "ppu", "lpPrivateNamespaceAttributes", lpPrivateNamespaceAttributes, "lpBoundaryDescriptor", lpBoundaryDescriptor, "lpAliasPrefix", lpAliasPrefix);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
HOOKDEF(VOID, WINAPI, DeleteBoundaryDescriptor, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE BoundaryDescriptor
) {
	ULONG_PTR ret = 0; (void)ret;  // void 関数: LOQ 用ダミー
	Old_DeleteBoundaryDescriptor(BoundaryDescriptor);
	LOQ_void("sync", "p", "BoundaryDescriptor", BoundaryDescriptor);
}

// -> hook_sync.c に追加 | category="sync" | winapi:Event Logging
HOOKDEF(BOOL, WINAPI, DeregisterEventSource, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Inout_ HANDLE hEventLog
) {
	BOOL ret;
	ret = Old_DeregisterEventSource(hEventLog);
	LOQ_bool("sync", "p", "hEventLog", hEventLog);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Event Tracing
// REVIEW: 戻り型 ULONG の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(ULONG, WINAPI, EventActivityIdControl, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ ULONG ControlCode,
	_Inout_ LPGUID ActivityId
) {
	ULONG ret;
	ret = Old_EventActivityIdControl(ControlCode, ActivityId);
	LOQ_nonzero("sync", "iP", "ControlCode", ControlCode, "ActivityId", ActivityId);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Event Tracing
// REVIEW: 戻り型 ULONG の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 ProviderId: 型 LPCGUID は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 EnableCallback: 型 PENABLECALLBACK は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 CallbackContext: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(ULONG, WINAPI, EventRegister, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCGUID ProviderId,
	_In_opt_ PENABLECALLBACK EnableCallback,
	_In_opt_ PVOID CallbackContext,
	_Out_ PREGHANDLE RegHandle
) {
	ULONG ret;
	ret = Old_EventRegister(ProviderId, EnableCallback, CallbackContext, RegHandle);
	LOQ_nonzero("sync", "pppP", "ProviderId", ProviderId, "EnableCallback", EnableCallback, "CallbackContext", CallbackContext, "RegHandle", RegHandle);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Event Tracing
// REVIEW: 戻り型 ULONG の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 RegHandle: 型 REGHANDLE を i(int32)で仮記録。要確認
// REVIEW: 引数 InformationClass: 型 EVENT_INFO_CLASS を i(int32)で仮記録。要確認
// REVIEW: 引数 EventInformation: 入力バッファとして InformationLength バイト分を内容ログ('b')。InformationLength が実データ長でない/出力用バッファなら 'p'(アドレスのみ)へ戻すこと
HOOKDEF(ULONG, WINAPI, EventSetInformation, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ REGHANDLE RegHandle,
	_In_ EVENT_INFO_CLASS InformationClass,
	_In_ PVOID EventInformation,
	_In_ ULONG InformationLength
) {
	ULONG ret;
	ret = Old_EventSetInformation(RegHandle, InformationClass, EventInformation, InformationLength);
	LOQ_nonzero("sync", "iibi", "RegHandle", RegHandle, "InformationClass", InformationClass, "EventInformation", (size_t)InformationLength, EventInformation, "InformationLength", InformationLength);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Event Tracing
// REVIEW: 戻り型 ULONG の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 RegHandle: 型 REGHANDLE を i(int32)で仮記録。要確認
HOOKDEF(ULONG, WINAPI, EventUnregister, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ REGHANDLE RegHandle
) {
	ULONG ret;
	ret = Old_EventUnregister(RegHandle);
	LOQ_nonzero("sync", "i", "RegHandle", RegHandle);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Event Tracing
// REVIEW: 戻り型 ULONG の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 RegHandle: 型 REGHANDLE を i(int32)で仮記録。要確認
// REVIEW: 引数 EventDescriptor: 型 PCEVENT_DESCRIPTOR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 ActivityId: 型 LPCGUID は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 RelatedActivityId: 型 LPCGUID は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 UserData: 型 PEVENT_DATA_DESCRIPTOR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(ULONG, WINAPI, EventWriteTransfer, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ REGHANDLE RegHandle,
	_In_ PCEVENT_DESCRIPTOR EventDescriptor,
	_In_opt_ LPCGUID ActivityId,
	_In_opt_ LPCGUID RelatedActivityId,
	_In_ ULONG UserDataCount,
	_In_opt_ PEVENT_DATA_DESCRIPTOR UserData
) {
	ULONG ret;
	ret = Old_EventWriteTransfer(RegHandle, EventDescriptor, ActivityId, RelatedActivityId, UserDataCount, UserData);
	LOQ_nonzero("sync", "ipppip", "RegHandle", RegHandle, "EventDescriptor", EventDescriptor, "ActivityId", ActivityId, "RelatedActivityId", RelatedActivityId, "UserDataCount", UserDataCount, "UserData", UserData);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
// REVIEW: 引数 lpBoundaryDescriptor: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(HANDLE, WINAPI, OpenPrivateNamespaceW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPVOID lpBoundaryDescriptor,
	_In_ LPCWSTR lpAliasPrefix
) {
	HANDLE ret;
	ret = Old_OpenPrivateNamespaceW(lpBoundaryDescriptor, lpAliasPrefix);
	LOQ_handle("sync", "pu", "lpBoundaryDescriptor", lpBoundaryDescriptor, "lpAliasPrefix", lpAliasPrefix);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Event Logging
// REVIEW: 引数 lpUNCServerName: 型 LPCTSTR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 lpSourceName: 型 LPCTSTR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(HANDLE, WINAPI, RegisterEventSource, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCTSTR lpUNCServerName,
	_In_ LPCTSTR lpSourceName
) {
	HANDLE ret;
	ret = Old_RegisterEventSource(lpUNCServerName, lpSourceName);
	LOQ_handle("sync", "pp", "lpUNCServerName", lpUNCServerName, "lpSourceName", lpSourceName);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Event Logging
HOOKDEF(HANDLE, WINAPI, RegisterEventSourceW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCWSTR lpUNCServerName,
	_In_ LPCWSTR lpSourceName
) {
	HANDLE ret;
	ret = Old_RegisterEventSourceW(lpUNCServerName, lpSourceName);
	LOQ_handle("sync", "uu", "lpUNCServerName", lpUNCServerName, "lpSourceName", lpSourceName);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
HOOKDEF(BOOL, WINAPI, ReleaseMutex, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hMutex
) {
	BOOL ret;
	ret = Old_ReleaseMutex(hMutex);
	LOQ_bool("sync", "p", "hMutex", hMutex);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Event Logging
// REVIEW: 引数 lpUserSid: 型 PSID は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 lpStrings: 型 LPCTSTR* は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 lpRawData: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(BOOL, WINAPI, ReportEvent, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hEventLog,
	_In_ WORD wType,
	_In_ WORD wCategory,
	_In_ DWORD dwEventID,
	_In_ PSID lpUserSid,
	_In_ WORD wNumStrings,
	_In_ DWORD dwDataSize,
	_In_ LPCTSTR* lpStrings,
	_In_ LPVOID lpRawData
) {
	BOOL ret;
	ret = Old_ReportEvent(hEventLog, wType, wCategory, dwEventID, lpUserSid, wNumStrings, dwDataSize, lpStrings, lpRawData);
	LOQ_bool("sync", "piiipiipp", "hEventLog", hEventLog, "wType", wType, "wCategory", wCategory, "dwEventID", dwEventID, "lpUserSid", lpUserSid, "wNumStrings", wNumStrings, "dwDataSize", dwDataSize, "lpStrings", lpStrings, "lpRawData", lpRawData);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Event Logging
// REVIEW: 引数 lpUserSid: 型 PSID は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 lpRawData: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(BOOL, WINAPI, ReportEventW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hEventLog,
	_In_ WORD wType,
	_In_ WORD wCategory,
	_In_ DWORD dwEventID,
	_In_ PSID lpUserSid,
	_In_ WORD wNumStrings,
	_In_ DWORD dwDataSize,
	_In_ LPCWSTR* lpStrings,
	_In_ LPVOID lpRawData
) {
	BOOL ret;
	ret = Old_ReportEventW(hEventLog, wType, wCategory, dwEventID, lpUserSid, wNumStrings, dwDataSize, lpStrings, lpRawData);
	LOQ_bool("sync", "piiipiiup", "hEventLog", hEventLog, "wType", wType, "wCategory", wCategory, "dwEventID", dwEventID, "lpUserSid", lpUserSid, "wNumStrings", wNumStrings, "dwDataSize", dwDataSize, "lpStrings", lpStrings, "lpRawData", lpRawData);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
// REVIEW: 引数 pfnCompletionRoutine: 型 PTIMERAPCROUTINE は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 lpArgToCompletionRoutine: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
// REVIEW: 引数 WakeContext: 型 PREASON_CONTEXT は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, SetWaitableTimerEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hTimer,
	_In_ const LARGE_INTEGER* lpDueTime,
	_In_ LONG lPeriod,
	_In_ PTIMERAPCROUTINE pfnCompletionRoutine,
	_In_ LPVOID lpArgToCompletionRoutine,
	_In_ PREASON_CONTEXT WakeContext,
	_In_ ULONG TolerableDelay
) {
	BOOL ret;
	ret = Old_SetWaitableTimerEx(hTimer, lpDueTime, lPeriod, pfnCompletionRoutine, lpArgToCompletionRoutine, WakeContext, TolerableDelay);
	LOQ_bool("sync", "pXipppi", "hTimer", hTimer, "lpDueTime", lpDueTime, "lPeriod", lPeriod, "pfnCompletionRoutine", pfnCompletionRoutine, "lpArgToCompletionRoutine", lpArgToCompletionRoutine, "WakeContext", WakeContext, "TolerableDelay", TolerableDelay);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
HOOKDEF(VOID, WINAPI, AcquireSRWLockExclusive, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Inout_ PSRWLOCK SRWLock
) {
	ULONG_PTR ret = 0; (void)ret;  // void 関数: LOQ 用ダミー
	Old_AcquireSRWLockExclusive(SRWLock);
	LOQ_void("sync", "P", "SRWLock", SRWLock);
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
// REVIEW: 引数 lpEventAttributes: 型 LPSECURITY_ATTRIBUTES は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(HANDLE, WINAPI, CreateEventW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPSECURITY_ATTRIBUTES lpEventAttributes,
	_In_ BOOL bManualReset,
	_In_ BOOL bInitialState,
	_In_opt_ LPCWSTR lpName
) {
	HANDLE ret;
	ret = Old_CreateEventW(lpEventAttributes, bManualReset, bInitialState, lpName);
	LOQ_handle("sync", "piiu", "lpEventAttributes", lpEventAttributes, "bManualReset", bManualReset, "bInitialState", bInitialState, "lpName", lpName);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
// REVIEW: 引数 lpTimerAttributes: 型 LPSECURITY_ATTRIBUTES は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(HANDLE, WINAPI, CreateWaitableTimerExW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPSECURITY_ATTRIBUTES lpTimerAttributes,
	_In_opt_ LPCWSTR lpTimerName,
	_In_ DWORD dwFlags,
	_In_ DWORD dwDesiredAccess
) {
	HANDLE ret;
	ret = Old_CreateWaitableTimerExW(lpTimerAttributes, lpTimerName, dwFlags, dwDesiredAccess);
	LOQ_handle("sync", "buii", "lpTimerAttributes", sizeof(SECURITY_ATTRIBUTES), lpTimerAttributes, "lpTimerName", lpTimerName, "dwFlags", dwFlags, "dwDesiredAccess", dwDesiredAccess);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
HOOKDEF(void, WINAPI, DeleteCriticalSection, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Inout_ LPCRITICAL_SECTION lpCriticalSection
) {
	ULONG_PTR ret = 0; (void)ret;  // void 関数: LOQ 用ダミー
	Old_DeleteCriticalSection(lpCriticalSection);
	LOQ_void("sync", "P", "lpCriticalSection", lpCriticalSection);
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
HOOKDEF(void, WINAPI, EnterCriticalSection, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Inout_ LPCRITICAL_SECTION lpCriticalSection
) {
	ULONG_PTR ret = 0; (void)ret;  // void 関数: LOQ 用ダミー
	Old_EnterCriticalSection(lpCriticalSection);
	LOQ_void("sync", "P", "lpCriticalSection", lpCriticalSection);
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
HOOKDEF(BOOL, WINAPI, InitializeCriticalSectionAndSpinCount, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ LPCRITICAL_SECTION lpCriticalSection,
	_In_ DWORD dwSpinCount
) {
	BOOL ret;
	ret = Old_InitializeCriticalSectionAndSpinCount(lpCriticalSection, dwSpinCount);
	LOQ_bool("sync", "Pi", "lpCriticalSection", lpCriticalSection, "dwSpinCount", dwSpinCount);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
HOOKDEF(BOOL, WINAPI, InitializeCriticalSectionEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ LPCRITICAL_SECTION lpCriticalSection,
	_In_ DWORD dwSpinCount,
	_In_ DWORD Flags
) {
	BOOL ret;
	ret = Old_InitializeCriticalSectionEx(lpCriticalSection, dwSpinCount, Flags);
	LOQ_bool("sync", "Pii", "lpCriticalSection", lpCriticalSection, "dwSpinCount", dwSpinCount, "Flags", Flags);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
HOOKDEF(void, WINAPI, LeaveCriticalSection, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Inout_ LPCRITICAL_SECTION lpCriticalSection
) {
	ULONG_PTR ret = 0; (void)ret;  // void 関数: LOQ 用ダミー
	Old_LeaveCriticalSection(lpCriticalSection);
	LOQ_void("sync", "P", "lpCriticalSection", lpCriticalSection);
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
HOOKDEF(VOID, WINAPI, ReleaseSRWLockExclusive, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Inout_ PSRWLOCK SRWLock
) {
	ULONG_PTR ret = 0; (void)ret;  // void 関数: LOQ 用ダミー
	Old_ReleaseSRWLockExclusive(SRWLock);
	LOQ_void("sync", "P", "SRWLock", SRWLock);
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
HOOKDEF(BOOL, WINAPI, SetEvent, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hEvent
) {
	BOOL ret;
	ret = Old_SetEvent(hEvent);
	LOQ_bool("sync", "p", "hEvent", hEvent);
	return ret;
}

// -> hook_sync.c に追加 | category="sync" | winapi:Synchronization
// REVIEW: 戻り型 DWORD の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(DWORD, WINAPI, WaitForSingleObject, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hHandle,
	_In_ DWORD dwMilliseconds
) {
	DWORD ret;
	ret = Old_WaitForSingleObject(hHandle, dwMilliseconds);
	LOQ_nonzero("sync", "pi", "hHandle", hHandle, "dwMilliseconds", dwMilliseconds);
	return ret;
}
/* >>> AUTOHOOK_pa_alk_004_baseboard_info_checker_rewrites_8 END <<< */

