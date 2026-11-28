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

/* >>> AUTOHOOK_pa_alk_109_mouse_event_checker_rewrites_4 BEGIN <<< */
// -> hook_window.c に追加 | category="windows" | winapi:Window Procedures
// REVIEW: 戻り型 LRESULT の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 wParam: 型 WPARAM を i(int32)で仮記録。要確認
// REVIEW: 引数 lParam: 型 LPARAM は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(LRESULT, WINAPI, DefWindowProcW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HWND hWnd,
	_In_ UINT Msg,
	_In_ WPARAM wParam,
	_In_ LPARAM lParam
) {
	LRESULT ret;
	ret = Old_DefWindowProcW(hWnd, Msg, wParam, lParam);
	LOQ_nonzero("windows", "piip", "hWnd", hWnd, "Msg", Msg, "wParam", wParam, "lParam", lParam);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Windows
HOOKDEF(BOOL, WINAPI, DestroyWindow, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HWND hWnd
) {
	BOOL ret;
	ret = Old_DestroyWindow(hWnd);
	LOQ_bool("windows", "p", "hWnd", hWnd);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Messages and Message Queues
// REVIEW: 戻り型 LRESULT の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 lpmsg: 型 const MSG* は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(LRESULT, WINAPI, DispatchMessageW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ const MSG* lpmsg
) {
	LRESULT ret;
	ret = Old_DispatchMessageW(lpmsg);
	// [可読性7.5] ② 固定サイズ構造体 MSG(入力)。PeekMessageW/TranslateMessage と同一の扱いで、
	// どのメッセージをディスパッチしたかを追えるようバイト内容を残す。
	// NULL は log.c の 'b' が 0 バイト扱いにする。
	LOQ_nonzero("windows", "b", "lpmsg", (size_t)(lpmsg ? sizeof(MSG) : 0), lpmsg);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Raw Input
// REVIEW: 戻り型 UINT の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 hRawInput: 型 HRAWINPUT は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 pData: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(UINT, WINAPI, GetRawInputData, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HRAWINPUT hRawInput,
	_In_ UINT uiCommand,
	_Out_opt_ LPVOID pData,
	_Inout_ PUINT pcbSize,
	_In_ UINT cbSizeHeader
) {
	UINT ret;
	ret = Old_GetRawInputData(hRawInput, uiCommand, pData, pcbSize, cbSizeHeader);
	LOQ_nonzero("windows", "pipIi", "hRawInput", hRawInput, "uiCommand", uiCommand, "pData", pData, "pcbSize", pcbSize, "cbSizeHeader", cbSizeHeader);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Window Classes
// REVIEW: 戻り型 LONG_PTR の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(LONG_PTR, WINAPI, GetWindowLongPtrW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HWND hWnd,
	_In_ int nIndex
) {
	LONG_PTR ret;
	ret = Old_GetWindowLongPtrW(hWnd, nIndex);
	LOQ_nonzero("windows", "pi", "hWnd", hWnd, "nIndex", nIndex);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Cursors
// REVIEW: 戻り型 HCURSOR の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(HCURSOR, WINAPI, LoadCursorW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ HINSTANCE hInstance,
	_In_ LPCWSTR lpCursorName
) {
	HCURSOR ret;
	ret = Old_LoadCursorW(hInstance, lpCursorName);
	LOQ_nonzero("windows", "pu", "hInstance", hInstance, "lpCursorName", lpCursorName);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Messages and Message Queues
HOOKDEF(BOOL, WINAPI, PeekMessageW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ LPMSG lpMsg,
	_In_opt_ HWND hWnd,
	_In_ UINT wMsgFilterMin,
	_In_ UINT wMsgFilterMax,
	_In_ UINT wRemoveMsg
) {
	BOOL ret;
	ret = Old_PeekMessageW(lpMsg, hWnd, wMsgFilterMin, wMsgFilterMax, wRemoveMsg);
	// [可読性7.5] Msg は ⑤出力構造体 MSG(windows.h 定義済み)。本検体(window_interaction_monitor)は
	// **受信したウィンドウメッセージ**で環境を判定するので message/wParam/lParam が核心。
	// 戻り値が 0 のときはメッセージを取得しておらず中身が無いので成功時のみ読む。
	LOQ_bool("windows", "bpiii", "lpMsg", (size_t)(ret && lpMsg ? sizeof(MSG) : 0), lpMsg, "hWnd", hWnd, "wMsgFilterMin", wMsgFilterMin, "wMsgFilterMax", wMsgFilterMax, "wRemoveMsg", wRemoveMsg);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Messages and Message Queues
HOOKDEF(VOID, WINAPI, PostQuitMessage, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ int nExitCode
) {
	ULONG_PTR ret = 0; (void)ret;  // void 関数: LOQ 用ダミー
	Old_PostQuitMessage(nExitCode);
	LOQ_void("windows", "i", "nExitCode", nExitCode);
}

// -> hook_window.c に追加 | category="windows" | winapi:Window Classes
// REVIEW: 戻り型 ATOM の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 lpwcx: 型 const WNDCLASSEXA* は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(ATOM, WINAPI, RegisterClassExA, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ const WNDCLASSEXA* lpwcx
) {
	ATOM ret;
	ret = Old_RegisterClassExA(lpwcx);
	// [可読性7.5] WNDCLASSEXA はバイトダンプではポインタ列で可読でない。読める実体は
	// lpszClassName(ANSI なので 's')。mitre_129 の RegisterClassExW(u) と同じ扱い。
	LOQ_nonzero("windows", "ps", "lpwcx", lpwcx, "ClassName", lpwcx ? lpwcx->lpszClassName : "");
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Raw Input
// REVIEW: 引数 pRawInputDevices: 型 PCRAWINPUTDEVICE は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, RegisterRawInputDevices, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ PCRAWINPUTDEVICE pRawInputDevices,
	_In_ UINT uiNumDevices,
	_In_ UINT cbSize
) {
	BOOL ret;
	ret = Old_RegisterRawInputDevices(pRawInputDevices, uiNumDevices, cbSize);
	LOQ_bool("windows", "piiiih", "pRawInputDevices", pRawInputDevices, "uiNumDevices", uiNumDevices, "cbSize", cbSize,
		"UsagePage", (pRawInputDevices && uiNumDevices >= 1 && cbSize >= sizeof(RAWINPUTDEVICE)) ? pRawInputDevices[0].usUsagePage : 0,
		"Usage", (pRawInputDevices && uiNumDevices >= 1 && cbSize >= sizeof(RAWINPUTDEVICE)) ? pRawInputDevices[0].usUsage : 0,
		"Flags", (pRawInputDevices && uiNumDevices >= 1 && cbSize >= sizeof(RAWINPUTDEVICE)) ? pRawInputDevices[0].dwFlags : 0);
	return ret;
}

// -> hook_window.c に追加 | category="windows" | winapi:Keyboard Input
// REVIEW: 引数 lpMsg: 型 const MSG* は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, TranslateMessage, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ const MSG* lpMsg
) {
	BOOL ret;
	ret = Old_TranslateMessage(lpMsg);
	// [可読性7.5] ② 固定サイズ構造体 MSG(入力)。PeekMessageW と対で、どのメッセージを
	// 翻訳したかが分かるようバイト内容を残す。NULL は log.c の b が 0 バイト扱いにする。
	LOQ_bool("windows", "b", "lpMsg", (size_t)(lpMsg ? sizeof(MSG) : 0), lpMsg);
	return ret;
}
/* >>> AUTOHOOK_pa_alk_109_mouse_event_checker_rewrites_4 END <<< */

