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
#include "misc.h"
#include "pipe.h"
#include "log.h"

#define StringAtomSize 0x100

extern void ProcessMessage(DWORD ProcessId, DWORD ThreadId);
extern void DumpSectionViewsForPid(DWORD Pid);

typedef DWORD (WINAPI * __GetWindowThreadProcessId)(
	__in HWND hWnd,
	__out_opt LPDWORD lpdwProcessId
);

__GetWindowThreadProcessId _GetWindowThreadProcessId;

DWORD WINAPI our_GetWindowThreadProcessId(
	__in HWND hWnd,
	__out_opt LPDWORD lpdwProcessId
) {
	lasterror_t lasterror;
	DWORD ret;

	get_lasterrors(&lasterror);
	if (!_GetWindowThreadProcessId) {
		_GetWindowThreadProcessId = (__GetWindowThreadProcessId)GetProcAddress(LoadLibraryA("user32"), "GetWindowThreadProcessId");
	}
	ret = _GetWindowThreadProcessId(hWnd, lpdwProcessId);
	set_lasterrors(&lasterror);
	return ret;
}

DWORD WINAPI GetThreadProcessId(
	__in DWORD ThreadId
) {
	lasterror_t lasterror;
	DWORD ret = 0;

	get_lasterrors(&lasterror);

	HANDLE hThread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, ThreadId);
	if (hThread) {
		ret = GetProcessIdOfThread(hThread);
		CloseHandle(hThread);
	}

	set_lasterrors(&lasterror);
	return ret;
}

typedef DWORD(WINAPI * __GetClassNameA)(
	_In_  HWND   hWnd,
	_Out_ LPTSTR lpClassName,
	_In_  int	nMaxCount
);

__GetClassNameA _GetClassNameA;

DWORD WINAPI our_GetClassNameA(
	_In_  HWND   hWnd,
	_Out_ LPSTR lpClassName,
	_In_  int	nMaxCount
) {
	lasterror_t lasterror;
	DWORD ret;

	get_lasterrors(&lasterror);
	if (!_GetClassNameA) {
		_GetClassNameA = (__GetClassNameA)GetProcAddress(LoadLibraryA("user32"), "GetClassNameA");
	}
	ret = _GetClassNameA(hWnd, lpClassName, nMaxCount);
	set_lasterrors(&lasterror);
	return ret;
}

HOOKDEF(HWND, WINAPI, FindWindowA,
	__in_opt  LPCTSTR lpClassName,
	__in_opt  LPCTSTR lpWindowName
) {
	// The atom must be in the low-order word of lpClassName;
	// the high-order word must be zero (from MSDN documentation.)
	HWND ret = Old_FindWindowA(lpClassName, lpWindowName);
	if(((DWORD_PTR) lpClassName & 0xffff) == (DWORD_PTR) lpClassName) {
		LOQ_nonnull("windows", "is", "ClassName", lpClassName, "WindowName", lpWindowName);
	}
	else {
		LOQ_nonnull("windows", "ss", "ClassName", lpClassName, "WindowName", lpWindowName);
	}
	return ret;
}

HOOKDEF(HWND, WINAPI, FindWindowW,
	__in_opt  LPWSTR lpClassName,
	__in_opt  LPWSTR lpWindowName
) {
	HWND ret = Old_FindWindowW(lpClassName, lpWindowName);
	if(((DWORD_PTR) lpClassName & 0xffff) == (DWORD_PTR) lpClassName) {
		LOQ_nonnull("windows", "iu", "ClassName", lpClassName, "WindowName", lpWindowName);
	}
	else {
		LOQ_nonnull("windows", "uu", "ClassName", lpClassName, "WindowName", lpWindowName);
	}
	return ret;
}

HOOKDEF(HWND, WINAPI, FindWindowExA,
	__in_opt  HWND hwndParent,
	__in_opt  HWND hwndChildAfter,
	__in_opt  LPCTSTR lpszClass,
	__in_opt  LPCTSTR lpszWindow
) {
	HWND ret = Old_FindWindowExA(hwndParent, hwndChildAfter, lpszClass,
		lpszWindow);

	// lpszClass can be one of the predefined window controls.. which lay in
	// the 0..ffff range
	if(((DWORD_PTR) lpszClass & 0xffff) == (DWORD_PTR) lpszClass) {
		LOQ_nonnull("windows", "is", "ClassName", lpszClass, "WindowName", lpszWindow);
	}
	else {
		LOQ_nonnull("windows", "ss", "ClassName", lpszClass, "WindowName", lpszWindow);
	}
	return ret;
}

HOOKDEF(HWND, WINAPI, FindWindowExW,
	__in_opt  HWND hwndParent,
	__in_opt  HWND hwndChildAfter,
	__in_opt  LPWSTR lpszClass,
	__in_opt  LPWSTR lpszWindow
) {
	HWND ret = Old_FindWindowExW(hwndParent, hwndChildAfter, lpszClass,
		lpszWindow);
	// lpszClass can be one of the predefined window controls.. which lay in
	// the 0..ffff range
	if(((DWORD_PTR) lpszClass & 0xffff) == (DWORD_PTR) lpszClass) {
		LOQ_nonnull("windows", "iu", "ClassName", lpszClass, "WindowName", lpszWindow);
	}
	else {
		LOQ_nonnull("windows", "uu", "ClassName", lpszClass, "WindowName", lpszWindow);
	}
	return ret;
}

HOOKDEF(BOOL, WINAPI, PostMessageA,
	_In_  HWND hWnd,
	_In_  UINT Msg,
	_In_  WPARAM wParam,
	_In_  LPARAM lParam
) {
	BOOL ret = Old_PostMessageA(hWnd, Msg, wParam, lParam);

	LOQ_bool("windows", "ph", "WindowHandle", hWnd, "Message", Msg);

	return ret;
}

HOOKDEF(BOOL, WINAPI, PostMessageW,
	_In_  HWND hWnd,
	_In_  UINT Msg,
	_In_  WPARAM wParam,
	_In_  LPARAM lParam
) {
	BOOL ret = Old_PostMessageW(hWnd, Msg, wParam, lParam);

	LOQ_bool("windows", "ph", "WindowHandle", hWnd, "Message", Msg);

	return ret;
}

HOOKDEF(BOOL, WINAPI, PostThreadMessageA,
	_In_  DWORD idThread,
	_In_  UINT Msg,
	_In_  WPARAM wParam,
	_In_  LPARAM lParam
) {
	BOOL ret = Old_PostThreadMessageA(idThread, Msg, wParam, lParam);

	DWORD pid = GetThreadProcessId(idThread);

	if (pid && pid != GetCurrentProcessId()) {
		DumpSectionViewsForPid(pid);
		ProcessMessage(pid, 0);
	}

	LOQ_bool("windows", "iii", "ProcessId", pid, "ThreadId", idThread, "Message", Msg);

	return ret;
}

HOOKDEF(BOOL, WINAPI, PostThreadMessageW,
	_In_  DWORD idThread,
	_In_  UINT Msg,
	_In_  WPARAM wParam,
	_In_  LPARAM lParam
) {
	BOOL ret = Old_PostThreadMessageW(idThread, Msg, wParam, lParam);

	DWORD pid = GetThreadProcessId(idThread);

	if (pid && pid != GetCurrentProcessId()) {
		DumpSectionViewsForPid(pid);
		ProcessMessage(pid, 0);
	}

	LOQ_bool("windows", "iii", "ProcessId", pid, "ThreadId", idThread, "Message", Msg);

	return ret;
}

HOOKDEF(BOOL, WINAPI, SendMessageA,
	_In_  HWND hWnd,
	_In_  UINT Msg,
	_In_  WPARAM wParam,
	_In_  LPARAM lParam
) {
	BOOL ret = Old_SendMessageA(hWnd, Msg, wParam, lParam);

	LOQ_bool("windows", "ph", "WindowHandle", hWnd, "Message", Msg);

	return ret;
}

HOOKDEF(BOOL, WINAPI, SendMessageW,
	_In_  HWND hWnd,
	_In_  UINT Msg,
	_In_  WPARAM wParam,
	_In_  LPARAM lParam
	) {
	BOOL ret = Old_SendMessageW(hWnd, Msg, wParam, lParam);

	LOQ_bool("windows", "ph", "WindowHandle", hWnd, "Message", Msg);

	return ret;
}

HOOKDEF(BOOL, WINAPI, SendNotifyMessageA,
	_In_  HWND hWnd,
	_In_  UINT Msg,
	_In_  WPARAM wParam,
	_In_  LPARAM lParam
) {
	BOOL ret;
	DWORD pid;
	lasterror_t lasterror;

	ret = Old_SendNotifyMessageA(hWnd, Msg, wParam, lParam);

	LOQ_bool("windows", "ph", "WindowHandle", hWnd, "Message", Msg);

	get_lasterrors(&lasterror);
	if (hWnd) {
		our_GetWindowThreadProcessId(hWnd, &pid);
		if (pid != GetCurrentProcessId()) {
			DumpSectionViewsForPid(pid);
			ProcessMessage(pid, 0);
		}
	}
	set_lasterrors(&lasterror);

	return ret;
}

HOOKDEF(BOOL, WINAPI, SendNotifyMessageW,
	_In_  HWND hWnd,
	_In_  UINT Msg,
	_In_  WPARAM wParam,
	_In_  LPARAM lParam
	) {
	BOOL ret;
	DWORD pid;
	lasterror_t lasterror;

	ret = Old_SendNotifyMessageW(hWnd, Msg, wParam, lParam);

	LOQ_bool("windows", "ph", "WindowHandle", hWnd, "Message", Msg);

	get_lasterrors(&lasterror);
	if (hWnd) {
		our_GetWindowThreadProcessId(hWnd, &pid);
		if (pid != GetCurrentProcessId()) {
			DumpSectionViewsForPid(pid);
			ProcessMessage(pid, 0);
		}
	}
	set_lasterrors(&lasterror);

	return ret;
}

HOOKDEF(LONG, WINAPI, SetWindowLongA,
	_In_ HWND hWnd,
	_In_ int nIndex,
	_In_ LONG dwNewLong
	) {
	DWORD pid;
	lasterror_t lasterror;
	LONG ret;
	BOOL isbad = FALSE;

	ret = Old_SetWindowLongA(hWnd, nIndex, dwNewLong);

	get_lasterrors(&lasterror);
	if (nIndex == 0 && hWnd) {
		our_GetWindowThreadProcessId(hWnd, &pid);
		if (pid != GetCurrentProcessId()) {
			char classname[StringAtomSize];
			memset(classname, 0, StringAtomSize);
			our_GetClassNameA(hWnd, classname, StringAtomSize);
			if (!stricmp(classname, "Shell_TrayWnd")) {
				DumpSectionViewsForPid(pid);
				ProcessMessage(pid, 0);
				isbad = TRUE;
			}
		}
	}
	set_lasterrors(&lasterror);

	if (isbad)
		LOQ_nonzero("windows", "pip", "WindowHandle", hWnd, "Index", nIndex, "NewLong", dwNewLong);

	return ret;
}

HOOKDEF(LONG_PTR, WINAPI, SetWindowLongPtrA,
	_In_ HWND hWnd,
	_In_ int nIndex,
	_In_ LONG_PTR dwNewLong
	) {
	DWORD pid;
	lasterror_t lasterror;
	LONG_PTR ret;
	BOOL isbad = FALSE;

	ret = Old_SetWindowLongPtrA(hWnd, nIndex, dwNewLong);

	get_lasterrors(&lasterror);
	if (nIndex == 0 && hWnd) {
		our_GetWindowThreadProcessId(hWnd, &pid);
		if (pid != GetCurrentProcessId()) {
			char classname[StringAtomSize];
			memset(classname, 0, StringAtomSize);
			our_GetClassNameA(hWnd, classname, StringAtomSize);
			if (!stricmp(classname, "Shell_TrayWnd")) {
				DumpSectionViewsForPid(pid);
				ProcessMessage(pid, 0);
				isbad = TRUE;
			}
		}
	}
	set_lasterrors(&lasterror);

	if (isbad)
		LOQ_nonzero("windows", "pip", "WindowHandle", hWnd, "Index", nIndex, "NewLong", dwNewLong);

	return ret;
}

HOOKDEF(LONG, WINAPI, SetWindowLongW,
	_In_ HWND hWnd,
	_In_ int nIndex,
	_In_ LONG dwNewLong
	) {
	DWORD pid;
	lasterror_t lasterror;
	LONG ret;
	BOOL isbad = FALSE;

	ret = Old_SetWindowLongW(hWnd, nIndex, dwNewLong);

	get_lasterrors(&lasterror);
	if (nIndex == 0 && hWnd) {
		our_GetWindowThreadProcessId(hWnd, &pid);
		if (pid != GetCurrentProcessId()) {
			char classname[StringAtomSize];
			memset(classname, 0, StringAtomSize);
			our_GetClassNameA(hWnd, classname, StringAtomSize);
			if (!stricmp(classname, "Shell_TrayWnd")) {
				DumpSectionViewsForPid(pid);
				ProcessMessage(pid, 0);
				isbad = TRUE;
			}
		}
	}
	set_lasterrors(&lasterror);

	if (isbad)
		LOQ_nonzero("windows", "pip", "WindowHandle", hWnd, "Index", nIndex, "NewLong", dwNewLong);

	return ret;

}

HOOKDEF(LONG_PTR, WINAPI, SetWindowLongPtrW,
	_In_ HWND hWnd,
	_In_ int nIndex,
	_In_ LONG_PTR dwNewLong
	) {
	DWORD pid;
	lasterror_t lasterror;
	LONG_PTR ret;
	BOOL isbad = FALSE;

	ret = Old_SetWindowLongPtrW(hWnd, nIndex, dwNewLong);

	get_lasterrors(&lasterror);
	if (nIndex == 0 && hWnd) {
		our_GetWindowThreadProcessId(hWnd, &pid);
		if (pid != GetCurrentProcessId()) {
			char classname[StringAtomSize];
			memset(classname, 0, StringAtomSize);
			our_GetClassNameA(hWnd, classname, StringAtomSize);
			if (!stricmp(classname, "Shell_TrayWnd")) {
				DumpSectionViewsForPid(pid);
				ProcessMessage(pid, 0);
				isbad = TRUE;
			}
		}
	}
	set_lasterrors(&lasterror);

	if (isbad)
		LOQ_nonzero("windows", "pip", "WindowHandle", hWnd, "Index", nIndex, "NewLong", dwNewLong);

	return ret;

}

HOOKDEF(BOOL, WINAPI, EnumWindows,
	_In_  WNDENUMPROC lpEnumFunc,
	_In_  LPARAM lParam
) {

	BOOL ret = Old_EnumWindows(lpEnumFunc, lParam);
	LOQ_bool("windows", "");
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, CreateWindowExA,
	__in DWORD dwExStyle,
	__in_opt LPCSTR lpClassName,
	__in_opt LPCSTR lpWindowName,
	__in DWORD dwStyle,
	__in int x,
	__in int y,
	__in int nWidth,
	__in int nHeight,
	__in_opt HWND hWndParent,
	__in_opt HMENU hMenu,
	__in_opt HINSTANCE hInstance,
	__in_opt LPVOID lpParam
) {
	HWND ret = (HWND)1;
	// lpClassName can be one of the predefined window controls.. which lay in
	// the 0..ffff range
	if (((DWORD_PTR)lpClassName & 0xffff) == (DWORD_PTR)lpClassName) {
		LOQ_nonnull("windows", "isiiiih", "ClassName", lpClassName, "WindowName", lpWindowName, "x", x, "y", y, "Width", nWidth, "Height", nHeight, "Style", dwStyle);
	}
	else {
		LOQ_nonnull("windows", "ssiiiih", "ClassName", lpClassName, "WindowName", lpWindowName, "x", x, "y", y, "Width", nWidth, "Height", nHeight, "Style", dwStyle);
	}

	return 0;
}

HOOKDEF_NOTAIL(WINAPI, CreateWindowExW,
	__in DWORD dwExStyle,
	__in_opt LPWSTR lpClassName,
	__in_opt LPWSTR lpWindowName,
	__in DWORD dwStyle,
	__in int x,
	__in int y,
	__in int nWidth,
	__in int nHeight,
	__in_opt HWND hWndParent,
	__in_opt HMENU hMenu,
	__in_opt HINSTANCE hInstance,
	__in_opt LPVOID lpParam
) {
	HWND ret = (HWND)1;
	// lpClassName can be one of the predefined window controls.. which lay in
	// the 0..ffff range
	if (((DWORD_PTR)lpClassName & 0xffff) == (DWORD_PTR)lpClassName) {
		LOQ_nonnull("windows", "iuiiiih", "ClassName", lpClassName, "WindowName", lpWindowName, "x", x, "y", y, "Width", nWidth, "Height", nHeight, "Style", dwStyle);
	}
	else {
		LOQ_nonnull("windows", "uuiiiih", "ClassName", lpClassName, "WindowName", lpWindowName, "x", x, "y", y, "Width", nWidth, "Height", nHeight, "Style", dwStyle);
	}
	return 0;
}

HOOKDEF(int, WINAPI, MessageBoxTimeoutW,
	__in HWND hwndOwner,
	__in LPCWSTR lpszText,
	__in LPCWSTR lpszCaption,
	__in UINT wStyle,
	__in WORD wLanguageId,
	__in DWORD dwTimeout
) {
	int ret = Old_MessageBoxTimeoutW(hwndOwner, lpszText, lpszCaption, wStyle, wLanguageId, dwTimeout);
	if (dwTimeout == INFINITE)
		LOQ_zero("windows", "uus", "Text", lpszText, "Caption", lpszCaption, "Timeout", "Infinite");
	else
		LOQ_zero("windows", "uui", "Text", lpszText, "Caption", lpszCaption, "Timeout", dwTimeout);
	return ret;
}

/* >>> AUTOHOOK_pa_alk_004_baseboard_info_checker_rewrites_8 BEGIN <<< */
// -> hook_window.c に追加 | category="windows" | winapi:Windows Shell
// REVIEW: 引数 SidToCheck: 型 PSID は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, CheckTokenMembership, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ HANDLE TokenHandle,
	_In_ PSID SidToCheck,
	_Out_ PBOOL IsMember
) {
	BOOL ret;
	ret = Old_CheckTokenMembership(TokenHandle, SidToCheck, IsMember);
	LOQ_bool("windows", "ppI", "TokenHandle", TokenHandle, "SidToCheck", SidToCheck, "IsMember", IsMember);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Windows Shell
// REVIEW: 引数 SidToCheck: 型 PSID は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, CheckTokenMembershipW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ HANDLE TokenHandle,
	_In_ PSID SidToCheck,
	_Out_ PBOOL IsMember
) {
	BOOL ret;
	ret = Old_CheckTokenMembershipW(TokenHandle, SidToCheck, IsMember);
	LOQ_bool("windows", "ppI", "TokenHandle", TokenHandle, "SidToCheck", SidToCheck, "IsMember", IsMember);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Windows
// REVIEW: 引数 lpEnumFunc: 型 WNDENUMPROC を i(int32)で仮記録。要確認
// REVIEW: 引数 lParam: 型 LPARAM は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, EnumWindowsW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ WNDENUMPROC lpEnumFunc,
	_In_ LPARAM lParam
) {
	BOOL ret;
	ret = Old_EnumWindowsW(lpEnumFunc, lParam);
	LOQ_bool("windows", "ip", "lpEnumFunc", lpEnumFunc, "lParam", lParam);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Multilingual User Interface (MUI)
HOOKDEF(BOOL, WINAPI, GetFileMUIPath, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD dwFlags,
	_In_ PCWSTR pcwszFilePath,
	_Inout_opt_ PWSTR pwszLanguage,
	_Inout_ PULONG pcchLanguage,
	_Out_opt_ PWSTR pwszFileMUIPath,
	_Inout_ PULONG pcchFileMUIPath,
	_Inout_ PULONGLONG pululEnumerator
) {
	BOOL ret;
	ret = Old_GetFileMUIPath(dwFlags, pcwszFilePath, pwszLanguage, pcchLanguage, pwszFileMUIPath, pcchFileMUIPath, pululEnumerator);
	LOQ_bool("windows", "iFuIFII", "dwFlags", dwFlags, "pcwszFilePath", pcwszFilePath, "pwszLanguage", pwszLanguage, "pcchLanguage", pcchLanguage, "pwszFileMUIPath", pwszFileMUIPath, "pcchFileMUIPath", pcchFileMUIPath, "pululEnumerator", pululEnumerator);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:System Information Functions
// REVIEW: 戻り型 UINT の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(UINT, WINAPI, GetSystemWindowsDirectoryW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ LPWSTR lpBuffer,
	_In_ UINT uSize
) {
	UINT ret;
	ret = Old_GetSystemWindowsDirectoryW(lpBuffer, uSize);
	LOQ_nonzero("windows", "ui", "lpBuffer", lpBuffer, "uSize", uSize);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Multilingual User Interface (MUI)
HOOKDEF(BOOL, WINAPI, GetThreadPreferredUILanguagesW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD dwFlags,
	_Out_ PULONG pulNumLanguages,
	_Out_opt_ PZZWSTR pwszLanguagesBuffer,
	_Inout_ PULONG pcchLanguagesBuffer
) {
	BOOL ret;
	ret = Old_GetThreadPreferredUILanguagesW(dwFlags, pulNumLanguages, pwszLanguagesBuffer, pcchLanguagesBuffer);
	LOQ_bool("windows", "iIPI", "dwFlags", dwFlags, "pulNumLanguages", pulNumLanguages, "pwszLanguagesBuffer", pwszLanguagesBuffer, "pcchLanguagesBuffer", pcchLanguagesBuffer);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Windows
// REVIEW: 戻り型 DWORD の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(DWORD, WINAPI, GetWindowThreadProcessId, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HWND hWnd,
	_Out_opt_ LPDWORD lpdwProcessId
) {
	DWORD ret;
	ret = Old_GetWindowThreadProcessId(hWnd, lpdwProcessId);
	LOQ_nonzero("windows", "pI", "hWnd", hWnd, "lpdwProcessId", lpdwProcessId);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Windows
// REVIEW: 戻り型 DWORD の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(DWORD, WINAPI, GetWindowThreadProcessIdW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HWND hWnd,
	_Out_opt_ LPDWORD lpdwProcessId
) {
	DWORD ret;
	ret = Old_GetWindowThreadProcessIdW(hWnd, lpdwProcessId);
	LOQ_nonzero("windows", "pI", "hWnd", hWnd, "lpdwProcessId", lpdwProcessId);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Windows Shell
HOOKDEF(HRESULT, WINAPI, PathCreateFromUrlW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ PCWSTR pszUrl,
	_Out_ PWSTR pszPath,
	_Inout_ DWORD* pcchPath,
	DWORD dwFlags
) {
	HRESULT ret;
	ret = Old_PathCreateFromUrlW(pszUrl, pszPath, pcchPath, dwFlags);
	LOQ_hresult("windows", "uFIi", "pszUrl", pszUrl, "pszPath", pszPath, "pcchPath", pcchPath, "dwFlags", dwFlags);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Windows Shell
// REVIEW: 引数 pszPath: 型 LPCTSTR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, PathIsNetworkPath, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCTSTR pszPath
) {
	BOOL ret;
	ret = Old_PathIsNetworkPath(pszPath);
	LOQ_bool("windows", "p", "pszPath", pszPath);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Windows Shell
HOOKDEF(BOOL, WINAPI, PathIsNetworkPathW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCWSTR pszPath
) {
	BOOL ret;
	ret = Old_PathIsNetworkPathW(pszPath);
	LOQ_bool("windows", "F", "pszPath", pszPath);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Windows Shell
HOOKDEF(HRESULT, WINAPI, SHGetFolderPath, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HWND hwndOwner,
	_In_ int nFolder,
	_In_ HANDLE hToken,
	_In_ DWORD dwFlags,
	_Out_ LPTSTR pszPath
) {
	HRESULT ret;
	ret = Old_SHGetFolderPath(hwndOwner, nFolder, hToken, dwFlags, pszPath);
	LOQ_hresult("windows", "pipiP", "hwndOwner", hwndOwner, "nFolder", nFolder, "hToken", hToken, "dwFlags", dwFlags, "pszPath", pszPath);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Multilingual User Interface (MUI)
// REVIEW: 引数 pwszLanguagesBuffer: 型 PCZZWSTR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, SetThreadPreferredUILanguagesW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD dwFlags,
	_In_opt_ PCZZWSTR pwszLanguagesBuffer,
	_Out_opt_ PULONG pulNumLanguages
) {
	BOOL ret;
	ret = Old_SetThreadPreferredUILanguagesW(dwFlags, pwszLanguagesBuffer, pulNumLanguages);
	LOQ_bool("windows", "ipI", "dwFlags", dwFlags, "pwszLanguagesBuffer", pwszLanguagesBuffer, "pulNumLanguages", pulNumLanguages);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Multilingual User Interface (MUI)
// REVIEW: 戻り型 LANGID の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 LangId: 型 LANGID を i(int32)で仮記録。要確認
HOOKDEF(LANGID, WINAPI, SetThreadUILanguage, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LANGID LangId
) {
	LANGID ret;
	ret = Old_SetThreadUILanguage(LangId);
	LOQ_nonzero("windows", "i", "LangId", LangId);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Multilingual User Interface (MUI)
// REVIEW: 戻り型 LANGID の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 LangId: 型 LANGID を i(int32)で仮記録。要確認
HOOKDEF(LANGID, WINAPI, SetThreadUILanguageW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LANGID LangId
) {
	LANGID ret;
	ret = Old_SetThreadUILanguageW(LangId);
	LOQ_nonzero("windows", "i", "LangId", LangId);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Windows Shell
// REVIEW: 引数 UrlIs: 型 URLIS を i(int32)で仮記録。要確認
HOOKDEF(BOOL, WINAPI, UrlIsW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ PCWSTR pszUrl,
	URLIS UrlIs
) {
	BOOL ret;
	ret = Old_UrlIsW(pszUrl, UrlIs);
	LOQ_bool("windows", "ui", "pszUrl", pszUrl, "UrlIs", UrlIs);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Windows Error Reporting (WER)
// REVIEW: 引数 pContext: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(HRESULT, WINAPI, WerRegisterRuntimeExceptionModule, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ PCWSTR pwszOutOfProcessCallbackDll,
	_In_opt_ PVOID pContext
) {
	HRESULT ret;
	ret = Old_WerRegisterRuntimeExceptionModule(pwszOutOfProcessCallbackDll, pContext);
	LOQ_hresult("windows", "up", "pwszOutOfProcessCallbackDll", pwszOutOfProcessCallbackDll, "pContext", pContext);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Windows Error Reporting (WER)
HOOKDEF(HRESULT, WINAPI, WerSetFlags, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD dwFlags
) {
	HRESULT ret;
	ret = Old_WerSetFlags(dwFlags);
	LOQ_hresult("windows", "i", "dwFlags", dwFlags);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Window Station and Desktop
HOOKDEF(HWINSTA, WINAPI, GetProcessWindowStation, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	void
) {
	HWINSTA ret;
	ret = Old_GetProcessWindowStation();
	LOQ_nonnull("windows", "");
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Multilingual User Interface (MUI)
HOOKDEF(BOOL, WINAPI, GetThreadPreferredUILanguages, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD dwFlags,
	_Out_ PULONG pulNumLanguages,
	_Out_opt_ PZZWSTR pwszLanguagesBuffer,
	_Inout_ PULONG pcchLanguagesBuffer
) {
	BOOL ret;
	ret = Old_GetThreadPreferredUILanguages(dwFlags, pulNumLanguages, pwszLanguagesBuffer, pcchLanguagesBuffer);
	LOQ_bool("windows", "iIPI", "dwFlags", dwFlags, "pulNumLanguages", pulNumLanguages, "pwszLanguagesBuffer", pwszLanguagesBuffer, "pcchLanguagesBuffer", pcchLanguagesBuffer);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Window Station and Desktop
// REVIEW: 引数 pvInfo: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(BOOL, WINAPI, GetUserObjectInformationW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hObj,
	_In_ int nIndex,
	_Out_opt_ PVOID pvInfo,
	_In_ DWORD nLength,
	_Out_opt_ LPDWORD lpnLengthNeeded
) {
	BOOL ret;
	ret = Old_GetUserObjectInformationW(hObj, nIndex, pvInfo, nLength, lpnLengthNeeded);
	// [7.5] ⑤/単一出力バッファ: desc「a buffer to receive the object information」。
	//       実書込長は *lpnLengthNeeded(実測16)、容量 nLength で上限を締める。
	//       nIndex(UOI_NAME/UOI_TYPE/UOI_FLAGS)で内容の型が変わるため、型に依らない b を使う。
	//       ★ _LOQ は成否に関わらず値式を評価するので、失敗時・長さ問い合わせ(pvInfo=NULL)は
	//         0 バイトになるようガードする。
	LOQ_bool("windows", "pibiI", "hObj", hObj, "nIndex", nIndex, "pvInfo", (size_t)((ret && pvInfo && lpnLengthNeeded) ? (*lpnLengthNeeded < nLength ? *lpnLengthNeeded : nLength) : 0), pvInfo, "nLength", nLength, "lpnLengthNeeded", lpnLengthNeeded);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Multilingual User Interface (MUI)
HOOKDEF(BOOL, WINAPI, GetUserPreferredUILanguages, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD dwFlags,
	_Out_ PULONG pulNumLanguages,
	_Out_opt_ PZZWSTR pwszLanguagesBuffer,
	_Inout_ PULONG pcchLanguagesBuffer
) {
	BOOL ret;
	ret = Old_GetUserPreferredUILanguages(dwFlags, pulNumLanguages, pwszLanguagesBuffer, pcchLanguagesBuffer);
	LOQ_bool("windows", "iIPI", "dwFlags", dwFlags, "pulNumLanguages", pulNumLanguages, "pwszLanguagesBuffer", pwszLanguagesBuffer, "pcchLanguagesBuffer", pcchLanguagesBuffer);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Multilingual User Interface (MUI)
// REVIEW: 引数 pwszLanguagesBuffer: 型 PCZZWSTR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, SetThreadPreferredUILanguages, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD dwFlags,
	_In_opt_ PCZZWSTR pwszLanguagesBuffer,
	_Out_opt_ PULONG pulNumLanguages
) {
	BOOL ret;
	ret = Old_SetThreadPreferredUILanguages(dwFlags, pwszLanguagesBuffer, pulNumLanguages);
	LOQ_bool("windows", "ipI", "dwFlags", dwFlags, "pwszLanguagesBuffer", pwszLanguagesBuffer, "pulNumLanguages", pulNumLanguages);
	return ret;
}
/* >>> AUTOHOOK_pa_alk_004_baseboard_info_checker_rewrites_8 END <<< */

