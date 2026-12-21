#pragma once

// Disable runtime assert popups/crashes inside injected Release builds.
#ifdef NDEBUG
#define IM_ASSERT(_EXPR)                            ((void)0)
#define IM_ASSERT_USER_ERROR(_EXPR,_MSG)            ((void)0)
#define IM_ASSERT_USER_ERROR_RET(_EXPR,_MSG)        do { if (!(_EXPR)) return; } while (0)
#define IM_ASSERT_USER_ERROR_RETV(_EXPR,_RETV,_MSG) do { if (!(_EXPR)) return _RETV; } while (0)
#endif
