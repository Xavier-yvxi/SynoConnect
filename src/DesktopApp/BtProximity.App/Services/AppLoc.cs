using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.Win32;

namespace BtProximity.App;

/// <summary>
/// 轻量级多语言本地化服务（支持 简体中文 / English 实时热切换）。
/// </summary>
public static class AppLoc
{
    public const string LangZhCn = "zh-CN";
    public const string LangEnUs = "en-US";

    public static string CurrentLanguage { get; private set; } = LangZhCn;
    public static bool IsEnglish => string.Equals(CurrentLanguage, LangEnUs, StringComparison.OrdinalIgnoreCase);

    public static string T(string zh, string en) => IsEnglish ? en : zh;

    public static string LoadInitialLanguage(string? configLanguage)
    {
        if (NormalizeLang(configLanguage) is { } fromCfg)
        {
            CurrentLanguage = fromCfg;
            return fromCfg;
        }
        try
        {
            using var hkcu = Registry.CurrentUser.OpenSubKey(@"Software\SynoConnect");
            if (NormalizeLang(hkcu?.GetValue("Language") as string) is { } fromUser)
            {
                CurrentLanguage = fromUser;
                return fromUser;
            }
        }
        catch { }
        try
        {
            using var hklm = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\BtProximity");
            if (NormalizeLang(hklm?.GetValue("Language") as string) is { } fromMachine)
            {
                CurrentLanguage = fromMachine;
                return fromMachine;
            }
        }
        catch { }
        CurrentLanguage = LangZhCn;
        return LangZhCn;
    }

    public static void SetLanguage(string? language)
    {
        CurrentLanguage = NormalizeLang(language) ?? LangZhCn;
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(@"Software\SynoConnect");
            key?.SetValue("Language", CurrentLanguage, RegistryValueKind.String);
        }
        catch { }
    }

    static string? NormalizeLang(string? lang)
    {
        if (string.IsNullOrWhiteSpace(lang)) return null;
        return lang.Trim().StartsWith("en", StringComparison.OrdinalIgnoreCase) ? LangEnUs : LangZhCn;
    }

    public static readonly DependencyProperty EnProperty =
        DependencyProperty.RegisterAttached("En", typeof(string), typeof(AppLoc), new PropertyMetadata(null));
    public static string? GetEn(DependencyObject obj) => (string?)obj.GetValue(EnProperty);
    public static void SetEn(DependencyObject obj, string? value) => obj.SetValue(EnProperty, value);

    static readonly DependencyProperty ZhProperty =
        DependencyProperty.RegisterAttached("Zh", typeof(string), typeof(AppLoc), new PropertyMetadata(null));

    public static readonly DependencyProperty EnHeaderProperty =
        DependencyProperty.RegisterAttached("EnHeader", typeof(string), typeof(AppLoc), new PropertyMetadata(null));
    public static string? GetEnHeader(DependencyObject obj) => (string?)obj.GetValue(EnHeaderProperty);
    public static void SetEnHeader(DependencyObject obj, string? value) => obj.SetValue(EnHeaderProperty, value);

    static readonly DependencyProperty ZhHeaderProperty =
        DependencyProperty.RegisterAttached("ZhHeader", typeof(string), typeof(AppLoc), new PropertyMetadata(null));

    public static readonly DependencyProperty EnPlaceholderProperty =
        DependencyProperty.RegisterAttached("EnPlaceholder", typeof(string), typeof(AppLoc), new PropertyMetadata(null));
    public static string? GetEnPlaceholder(DependencyObject obj) => (string?)obj.GetValue(EnPlaceholderProperty);
    public static void SetEnPlaceholder(DependencyObject obj, string? value) => obj.SetValue(EnPlaceholderProperty, value);

    static readonly DependencyProperty ZhPlaceholderProperty =
        DependencyProperty.RegisterAttached("ZhPlaceholder", typeof(string), typeof(AppLoc), new PropertyMetadata(null));

    public static readonly DependencyProperty EnTooltipProperty =
        DependencyProperty.RegisterAttached("EnTooltip", typeof(string), typeof(AppLoc), new PropertyMetadata(null));
    public static string? GetEnTooltip(DependencyObject obj) => (string?)obj.GetValue(EnTooltipProperty);
    public static void SetEnTooltip(DependencyObject obj, string? value) => obj.SetValue(EnTooltipProperty, value);

    static readonly DependencyProperty ZhTooltipProperty =
        DependencyProperty.RegisterAttached("ZhTooltip", typeof(string), typeof(AppLoc), new PropertyMetadata(null));

    public static readonly DependencyProperty EnMessageProperty =
        DependencyProperty.RegisterAttached("EnMessage", typeof(string), typeof(AppLoc), new PropertyMetadata(null));
    public static string? GetEnMessage(DependencyObject obj) => (string?)obj.GetValue(EnMessageProperty);
    public static void SetEnMessage(DependencyObject obj, string? value) => obj.SetValue(EnMessageProperty, value);

    static readonly DependencyProperty ZhMessageProperty =
        DependencyProperty.RegisterAttached("ZhMessage", typeof(string), typeof(AppLoc), new PropertyMetadata(null));

    public static void ApplyTree(DependencyObject? root)
    {
        if (root is null) return;
        var visited = new HashSet<DependencyObject>();
        WalkAndApply(root, visited);
    }

    static void WalkAndApply(DependencyObject node, HashSet<DependencyObject> visited)
    {
        if (!visited.Add(node)) return;

        ApplyElement(node);

        if (node is NavigationView nav)
        {
            foreach (var item in nav.MenuItems)
                if (item is DependencyObject d) WalkAndApply(d, visited);
            foreach (var item in nav.FooterMenuItems)
                if (item is DependencyObject d) WalkAndApply(d, visited);
            if (nav.Content is DependencyObject contentDep)
                WalkAndApply(contentDep, visited);
        }

        if (node is Expander exp)
        {
            if (exp.Header is DependencyObject hDep) WalkAndApply(hDep, visited);
            if (exp.Content is DependencyObject cDep) WalkAndApply(cDep, visited);
        }
        else if (node is ComboBox cb)
        {
            foreach (var item in cb.Items)
                if (item is DependencyObject itemDep) WalkAndApply(itemDep, visited);
        }
        else if (node is ContentControl cc && cc.Content is DependencyObject childDep)
        {
            WalkAndApply(childDep, visited);
        }

        int count = VisualTreeHelper.GetChildrenCount(node);
        for (int i = 0; i < count; i++)
        {
            WalkAndApply(VisualTreeHelper.GetChild(node, i), visited);
        }
    }

    static void ApplyElement(DependencyObject node)
    {
        if (GetEn(node) is string enText)
        {
            switch (node)
            {
                case TextBlock tb:
                    if (tb.GetValue(ZhProperty) is not string zhTb)
                    {
                        zhTb = tb.Text;
                        tb.SetValue(ZhProperty, zhTb);
                    }
                    tb.Text = IsEnglish ? enText : zhTb;
                    break;
                case ContentControl cc when cc.Content is string sContent:
                    if (cc.GetValue(ZhProperty) is not string zhCc)
                    {
                        zhCc = sContent;
                        cc.SetValue(ZhProperty, zhCc);
                    }
                    cc.Content = IsEnglish ? enText : zhCc;
                    break;
                case NavigationViewItem nvi when nvi.Content is string sNav:
                    if (nvi.GetValue(ZhProperty) is not string zhNav)
                    {
                        zhNav = sNav;
                        nvi.SetValue(ZhProperty, zhNav);
                    }
                    nvi.Content = IsEnglish ? enText : zhNav;
                    break;
                case InfoBar ib:
                    if (ib.GetValue(ZhProperty) is not string zhIb)
                    {
                        zhIb = ib.Title;
                        ib.SetValue(ZhProperty, zhIb);
                    }
                    ib.Title = IsEnglish ? enText : zhIb;
                    break;
            }
        }

        if (GetEnHeader(node) is string enHeader)
        {
            switch (node)
            {
                case ToggleSwitch ts when ts.Header is string sTs:
                    if (ts.GetValue(ZhHeaderProperty) is not string zhTs)
                    {
                        zhTs = sTs;
                        ts.SetValue(ZhHeaderProperty, zhTs);
                    }
                    ts.Header = IsEnglish ? enHeader : zhTs;
                    break;
                case NumberBox nb when nb.Header is string sNb:
                    if (nb.GetValue(ZhHeaderProperty) is not string zhNb)
                    {
                        zhNb = sNb;
                        nb.SetValue(ZhHeaderProperty, zhNb);
                    }
                    nb.Header = IsEnglish ? enHeader : zhNb;
                    break;
                case TextBox tb when tb.Header is string sTb:
                    if (tb.GetValue(ZhHeaderProperty) is not string zhTb)
                    {
                        zhTb = sTb;
                        tb.SetValue(ZhHeaderProperty, zhTb);
                    }
                    tb.Header = IsEnglish ? enHeader : zhTb;
                    break;
                case ComboBox cb when cb.Header is string sCb:
                    if (cb.GetValue(ZhHeaderProperty) is not string zhCb)
                    {
                        zhCb = sCb;
                        cb.SetValue(ZhHeaderProperty, zhCb);
                    }
                    cb.Header = IsEnglish ? enHeader : zhCb;
                    break;
                case Expander exp when exp.Header is string sExp:
                    if (exp.GetValue(ZhHeaderProperty) is not string zhExp)
                    {
                        zhExp = sExp;
                        exp.SetValue(ZhHeaderProperty, zhExp);
                    }
                    exp.Header = IsEnglish ? enHeader : zhExp;
                    break;
                case PasswordBox pb when pb.Header is string sPb:
                    if (pb.GetValue(ZhHeaderProperty) is not string zhPb)
                    {
                        zhPb = sPb;
                        pb.SetValue(ZhHeaderProperty, zhPb);
                    }
                    pb.Header = IsEnglish ? enHeader : zhPb;
                    break;
            }
        }

        if (GetEnPlaceholder(node) is string enPh)
        {
            if (node is TextBox tbox)
            {
                if (tbox.GetValue(ZhPlaceholderProperty) is not string zhPh)
                {
                    zhPh = tbox.PlaceholderText;
                    tbox.SetValue(ZhPlaceholderProperty, zhPh);
                }
                tbox.PlaceholderText = IsEnglish ? enPh : zhPh;
            }
            else if (node is PasswordBox pbox)
            {
                if (pbox.GetValue(ZhPlaceholderProperty) is not string zhPbPh)
                {
                    zhPbPh = pbox.PlaceholderText;
                    pbox.SetValue(ZhPlaceholderProperty, zhPbPh);
                }
                pbox.PlaceholderText = IsEnglish ? enPh : zhPbPh;
            }
        }

        if (GetEnMessage(node) is string enMsg && node is InfoBar ibMsg)
        {
            if (ibMsg.GetValue(ZhMessageProperty) is not string zhMsg)
            {
                zhMsg = ibMsg.Message;
                ibMsg.SetValue(ZhMessageProperty, zhMsg);
            }
            ibMsg.Message = IsEnglish ? enMsg : zhMsg;
        }

        if (GetEnTooltip(node) is string enTip && ToolTipService.GetToolTip(node) is string sTip)
        {
            if (node.GetValue(ZhTooltipProperty) is not string zhTip)
            {
                zhTip = sTip;
                node.SetValue(ZhTooltipProperty, zhTip);
            }
            ToolTipService.SetToolTip(node, IsEnglish ? enTip : zhTip);
        }
    }
}
