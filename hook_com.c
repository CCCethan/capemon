
#include "hooking.h"
#include "log.h"
#include "CAPE\CAPE.h"
#include <Wbemidl.h>

BOOL ContainsNamespace(const wchar_t* resource, const wchar_t* target) {
	/*
	* Basically case insensitive strstr except we don't care about forward/backward slashes.
	* Used for namespace checks in WbemLocator_ConnectServer
	*/
	if (!resource || !target) {
		return FALSE;
	}

	// Iterate through the resource string to find a starting match point
	for (; *resource; ++resource) {
		const wchar_t* h = resource; // Haystack pointer
		const wchar_t* n = target;   // Needle pointer

		// Attempt to match the target string from the current position
		while (*h && *n) {
			BOOL isSlashMatch = (*h == L'/' || *h == L'\\') && (*n == L'/' || *n == L'\\');
			if (isSlashMatch || (towlower(*h) == towlower(*n))) {
				h++;
				n++;
			}
			else {
				// Break on mismatch
				break;
			}
		}

		// If we reached the end of the target string, it's a successful match
		if (*n == L'\0') {
			return TRUE;
		}
	}

	return FALSE;
}

__declspec(thread) BOOL bHookViaWbemLocator;
HOOKDEF(HRESULT, WINAPI, WbemLocator_ConnectServer,
	_In_	PVOID			_this,
	_In_	const BSTR		strNetworkResource,
	_In_	const BSTR		strUser,
	_In_	const BSTR		strPassword,
	_In_	const BSTR		strLocale,
	_In_	long			lSecurityFlags,
	_In_	const BSTR		strAuthority,
	_In_	IWbemContext	*pCtx,
	_Out_	IWbemServices	**ppNamespace
) {
	HRESULT ret;
	ret = Old_WbemLocator_ConnectServer(_this, strNetworkResource, strUser, strPassword, strLocale, lSecurityFlags, strAuthority, pCtx, ppNamespace);

	if (ret == S_OK && (
		ContainsNamespace(strNetworkResource, L"ROOT\\CIMV2") ||
		ContainsNamespace(strNetworkResource, L"ROOT\\SecurityCenter2") ||
		ContainsNamespace(strNetworkResource, L"ROOT\\Microsoft\\Windows\\Defender") ||
		ContainsNamespace(strNetworkResource, L"ROOT\\subscription") ||
		ContainsNamespace(strNetworkResource, L"ROOT\\Microsoft\\Windows\\TaskScheduler")
	)) 
	{
		bHookViaWbemLocator = TRUE;
		set_com_hooks(NULL, NULL, *ppNamespace);
		bHookViaWbemLocator = FALSE;
	}

	LOQ_hresult("com", "uu", "NetworkResource", strNetworkResource, "User", strUser);
	return ret;
}

/* >>> AUTOHOOK_pa_alk_004_baseboard_info_checker_rewrites_8 BEGIN <<< */
// -> hook_com.c に追加 | category="com" | winapi:COM
HOOKDEF(HRESULT, WINAPI, CoCreateGuid, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ GUID* pguid
) {
	HRESULT ret;
	ret = Old_CoCreateGuid(pguid);
	LOQ_hresult("com", "P", "pguid", pguid);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:COM
HOOKDEF(HRESULT, WINAPI, CoGetContextToken, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ ULONG_PTR* pToken
) {
	HRESULT ret;
	ret = Old_CoGetContextToken(pToken);
	LOQ_hresult("com", "I", "pToken", pToken);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:COM
// REVIEW: 引数 riid: 型 REFIID を i(int32)で仮記録。要確認
// REVIEW: 引数 ppv: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(HRESULT, WINAPI, CoGetObjectContext, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ REFIID riid,
	_Out_ LPVOID* ppv
) {
	HRESULT ret;
	ret = Old_CoGetObjectContext(riid, ppv);
	LOQ_hresult("com", "ip", "riid", riid, "ppv", ppv);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:COM
HOOKDEF(HRESULT, WINAPI, CoWaitForMultipleHandles, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD dwFlags,
	_In_ DWORD dwTimeout,
	_In_ ULONG cHandles,
	_In_ LPHANDLE pHandles,
	_Out_ LPDWORD lpdwindex
) {
	HRESULT ret;
	ret = Old_CoWaitForMultipleHandles(dwFlags, dwTimeout, cHandles, pHandles, lpdwindex);
	LOQ_hresult("com", "iiiPI", "dwFlags", dwFlags, "dwTimeout", dwTimeout, "cHandles", cHandles, "pHandles", pHandles, "lpdwindex", lpdwindex);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(int, WINAPI, CompareStringOrdinal, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCWSTR lpString1,
	_In_ int cchCount1,
	_In_ LPCWSTR lpString2,
	_In_ int cchCount2,
	_In_ BOOL bIgnoreCase
) {
	int ret;
	ret = Old_CompareStringOrdinal(lpString1, cchCount1, lpString2, cchCount2, bIgnoreCase);
	LOQ_nonzero("com", "uiuii", "lpString1", lpString1, "cchCount1", cchCount1, "lpString2", lpString2, "cchCount2", cchCount2, "bIgnoreCase", bIgnoreCase);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
HOOKDEF(BOOL, WINAPI, GetConsoleModeW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hConsoleHandle,
	_Out_ LPDWORD lpMode
) {
	BOOL ret;
	ret = Old_GetConsoleModeW(hConsoleHandle, lpMode);
	LOQ_bool("com", "pI", "hConsoleHandle", hConsoleHandle, "lpMode", lpMode);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
// REVIEW: 戻り型 UINT の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(UINT, WINAPI, GetConsoleOutputCPW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	void
) {
	UINT ret;
	ret = Old_GetConsoleOutputCPW();
	LOQ_nonzero("com", "");
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
HOOKDEF(BOOL, WINAPI, GetConsoleScreenBufferInfo, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hConsoleOutput,
	_Out_ PCONSOLE_SCREEN_BUFFER_INFO lpConsoleScreenBufferInfo
) {
	BOOL ret;
	ret = Old_GetConsoleScreenBufferInfo(hConsoleOutput, lpConsoleScreenBufferInfo);
	LOQ_bool("com", "pP", "hConsoleOutput", hConsoleOutput, "lpConsoleScreenBufferInfo", lpConsoleScreenBufferInfo);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
HOOKDEF(BOOL, WINAPI, GetConsoleScreenBufferInfoW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hConsoleOutput,
	_Out_ PCONSOLE_SCREEN_BUFFER_INFO lpConsoleScreenBufferInfo
) {
	BOOL ret;
	ret = Old_GetConsoleScreenBufferInfoW(hConsoleOutput, lpConsoleScreenBufferInfo);
	LOQ_bool("com", "pP", "hConsoleOutput", hConsoleOutput, "lpConsoleScreenBufferInfo", lpConsoleScreenBufferInfo);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
// REVIEW: 戻り型 DWORD の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(DWORD, WINAPI, GetConsoleTitle, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ LPTSTR lpConsoleTitle,
	_In_ DWORD nSize
) {
	DWORD ret;
	ret = Old_GetConsoleTitle(lpConsoleTitle, nSize);
	LOQ_nonzero("com", "Pi", "lpConsoleTitle", lpConsoleTitle, "nSize", nSize);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
// REVIEW: 戻り型 DWORD の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(DWORD, WINAPI, GetConsoleTitleW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_Out_ LPWSTR lpConsoleTitle,
	_In_ DWORD nSize
) {
	DWORD ret;
	ret = Old_GetConsoleTitleW(lpConsoleTitle, nSize);
	LOQ_nonzero("com", "ui", "lpConsoleTitle", lpConsoleTitle, "nSize", nSize);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
HOOKDEF(BOOL, WINAPI, GetCurrentConsoleFontEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hConsoleOutput,
	_In_ BOOL bMaximumWindow,
	_Out_ PCONSOLE_FONT_INFOEX lpConsoleCurrentFontEx
) {
	BOOL ret;
	ret = Old_GetCurrentConsoleFontEx(hConsoleOutput, bMaximumWindow, lpConsoleCurrentFontEx);
	LOQ_bool("com", "piP", "hConsoleOutput", hConsoleOutput, "bMaximumWindow", bMaximumWindow, "lpConsoleCurrentFontEx", lpConsoleCurrentFontEx);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
HOOKDEF(BOOL, WINAPI, GetCurrentConsoleFontExW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hConsoleOutput,
	_In_ BOOL bMaximumWindow,
	_Out_ PCONSOLE_FONT_INFOEX lpConsoleCurrentFontEx
) {
	BOOL ret;
	ret = Old_GetCurrentConsoleFontExW(hConsoleOutput, bMaximumWindow, lpConsoleCurrentFontEx);
	LOQ_bool("com", "piP", "hConsoleOutput", hConsoleOutput, "bMaximumWindow", bMaximumWindow, "lpConsoleCurrentFontEx", lpConsoleCurrentFontEx);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
// REVIEW: 引数 HandlerRoutine: 型 PHANDLER_ROUTINE は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, SetConsoleCtrlHandler, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ PHANDLER_ROUTINE HandlerRoutine,
	_In_ BOOL Add
) {
	BOOL ret;
	ret = Old_SetConsoleCtrlHandler(HandlerRoutine, Add);
	LOQ_bool("com", "pi", "HandlerRoutine", HandlerRoutine, "Add", Add);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
// REVIEW: 引数 HandlerRoutine: 型 PHANDLER_ROUTINE は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, SetConsoleCtrlHandlerW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ PHANDLER_ROUTINE HandlerRoutine,
	_In_ BOOL Add
) {
	BOOL ret;
	ret = Old_SetConsoleCtrlHandlerW(HandlerRoutine, Add);
	LOQ_bool("com", "pi", "HandlerRoutine", HandlerRoutine, "Add", Add);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
HOOKDEF(BOOL, WINAPI, SetConsoleModeW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hConsoleHandle,
	_In_ DWORD dwMode
) {
	BOOL ret;
	ret = Old_SetConsoleModeW(hConsoleHandle, dwMode);
	LOQ_bool("com", "pi", "hConsoleHandle", hConsoleHandle, "dwMode", dwMode);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
// REVIEW: 引数 lpConsoleTitle: 型 LPCTSTR は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(BOOL, WINAPI, SetConsoleTitle, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCTSTR lpConsoleTitle
) {
	BOOL ret;
	ret = Old_SetConsoleTitle(lpConsoleTitle);
	LOQ_bool("com", "p", "lpConsoleTitle", lpConsoleTitle);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
HOOKDEF(BOOL, WINAPI, SetConsoleTitleW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LPCWSTR lpConsoleTitle
) {
	BOOL ret;
	ret = Old_SetConsoleTitleW(lpConsoleTitle);
	LOQ_bool("com", "u", "lpConsoleTitle", lpConsoleTitle);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:COM
// REVIEW: 引数 pvReserved: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(HRESULT, WINAPI, CoInitializeEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPVOID pvReserved,
	_In_ DWORD dwCoInit
) {
	HRESULT ret;
	ret = Old_CoInitializeEx(pvReserved, dwCoInit);
	LOQ_hresult("com", "pi", "pvReserved", pvReserved, "dwCoInit", dwCoInit);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:COM
HOOKDEF(LPVOID, WINAPI, CoTaskMemAlloc, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ SIZE_T cb
) {
	LPVOID ret;
	ret = Old_CoTaskMemAlloc(cb);
	LOQ_nonnull("com", "i", "cb", cb);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:COM
// REVIEW: 引数 pv: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(void, WINAPI, CoTaskMemFree, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPVOID pv
) {
	ULONG_PTR ret = 0; (void)ret;  // void 関数: LOQ 用ダミー
	Old_CoTaskMemFree(pv);
	LOQ_void("com", "p", "pv", pv);
}

// -> hook_com.c に追加 | category="com" | winapi:COM
HOOKDEF(void, WINAPI, CoUninitialize, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	void
) {
	ULONG_PTR ret = 0; (void)ret;  // void 関数: LOQ 用ダミー
	Old_CoUninitialize();
	LOQ_void("com", "");
}

// -> hook_com.c に追加 | category="com" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 lpVersionInformation: 型 LPNLSVERSIONINFO は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
// REVIEW: 引数 lpReserved: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
// REVIEW: 引数 lParam: 型 LPARAM は自動解釈不可(構造体等)。アドレスのみ記録。内容が重要なら該当メンバを手動でログ
HOOKDEF(int, WINAPI, CompareStringEx, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_opt_ LPCWSTR lpLocaleName,
	_In_ DWORD dwCmpFlags,
	_In_ LPCWSTR lpString1,
	_In_ int cchCount1,
	_In_ LPCWSTR lpString2,
	_In_ int cchCount2,
	_In_opt_ LPNLSVERSIONINFO lpVersionInformation,
	_In_opt_ LPVOID lpReserved,
	_In_opt_ LPARAM lParam
) {
	int ret;
	ret = Old_CompareStringEx(lpLocaleName, dwCmpFlags, lpString1, cchCount1, lpString2, cchCount2, lpVersionInformation, lpReserved, lParam);
	LOQ_nonzero("com", "uiuiuippp", "lpLocaleName", lpLocaleName, "dwCmpFlags", dwCmpFlags, "lpString1", lpString1, "cchCount1", cchCount1, "lpString2", lpString2, "cchCount2", cchCount2, "lpVersionInformation", lpVersionInformation, "lpReserved", lpReserved, "lParam", lParam);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:National Language Support (NLS)
// REVIEW: 戻り型 int の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
// REVIEW: 引数 Locale: 型 LCID を i(int32)で仮記録。要確認
HOOKDEF(int, WINAPI, CompareStringW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ LCID Locale,
	_In_ DWORD dwCmpFlags,
	_In_ LPCWSTR lpString1,
	_In_ int cchCount1,
	_In_ LPCWSTR lpString2,
	_In_ int cchCount2
) {
	int ret;
	ret = Old_CompareStringW(Locale, dwCmpFlags, lpString1, cchCount1, lpString2, cchCount2);
	LOQ_nonzero("com", "iiuiui", "Locale", Locale, "dwCmpFlags", dwCmpFlags, "lpString1", lpString1, "cchCount1", cchCount1, "lpString2", lpString2, "cchCount2", cchCount2);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
HOOKDEF(BOOL, WINAPI, GetConsoleMode, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hConsoleHandle,
	_Out_ LPDWORD lpMode
) {
	BOOL ret;
	ret = Old_GetConsoleMode(hConsoleHandle, lpMode);
	LOQ_bool("com", "pI", "hConsoleHandle", hConsoleHandle, "lpMode", lpMode);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
// REVIEW: 戻り型 UINT の成功判定が曖昧 -> LOQ_nonzero を仮採用。0=成功のAPIなら LOQ_zero 等へ変更
HOOKDEF(UINT, WINAPI, GetConsoleOutputCP, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	void
) {
	UINT ret;
	ret = Old_GetConsoleOutputCP();
	LOQ_nonzero("com", "");
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
HOOKDEF(HANDLE, WINAPI, GetStdHandle, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD nStdHandle
) {
	HANDLE ret;
	ret = Old_GetStdHandle(nStdHandle);
	LOQ_handle("com", "i", "nStdHandle", nStdHandle);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
// REVIEW: 引数 lpBuffer: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
// REVIEW: 引数 pInputControl: 生バッファ(void*)。アドレスのみ記録。長さ引数と対にして 'b'(size_t,buf)/'S'(int,buf) 指定にすれば内容を人間可読で記録できる
HOOKDEF(BOOL, WINAPI, ReadConsoleW, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hConsoleInput,
	_Out_ LPVOID lpBuffer,
	_In_ DWORD nNumberOfCharsToRead,
	_Out_ LPDWORD lpNumberOfCharsRead,
	_In_opt_ LPVOID pInputControl
) {
	BOOL ret;
	ret = Old_ReadConsoleW(hConsoleInput, lpBuffer, nNumberOfCharsToRead, lpNumberOfCharsRead, pInputControl);
	LOQ_bool("com", "ppiIp", "hConsoleInput", hConsoleInput, "lpBuffer", lpBuffer, "nNumberOfCharsToRead", nNumberOfCharsToRead, "lpNumberOfCharsRead", lpNumberOfCharsRead, "pInputControl", pInputControl);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
HOOKDEF(BOOL, WINAPI, SetConsoleMode, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ HANDLE hConsoleHandle,
	_In_ DWORD dwMode
) {
	BOOL ret;
	ret = Old_SetConsoleMode(hConsoleHandle, dwMode);
	LOQ_bool("com", "pi", "hConsoleHandle", hConsoleHandle, "dwMode", dwMode);
	return ret;
}

// -> hook_com.c に追加 | category="com" | winapi:Consoles
HOOKDEF(BOOL, WINAPI, SetStdHandle, // 呼出規約は WINAPI 仮定(socket/native/CRT系は要確認)
	_In_ DWORD nStdHandle,
	_In_ HANDLE hHandle
) {
	BOOL ret;
	ret = Old_SetStdHandle(nStdHandle, hHandle);
	LOQ_bool("com", "ip", "nStdHandle", nStdHandle, "hHandle", hHandle);
	return ret;
}
/* >>> AUTOHOOK_pa_alk_004_baseboard_info_checker_rewrites_8 END <<< */

