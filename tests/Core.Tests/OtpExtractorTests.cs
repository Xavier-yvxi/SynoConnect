using BtProximity.Core;
using Xunit;

public class OtpExtractorTests
{
    [Theory]
    [InlineData("短信", "您的验证码为123456，5分钟内有效。", "123456")]
    [InlineData("安全中心", "登录码：849201，切勿泄露给他人。", "849201")]
    [InlineData("Auth", "Your verification code is 9042.", "9042")]
    [InlineData("GitHub", "One-time passcode: A1B2C3", "A1B2C3")]
    [InlineData("银行通知", "动态码 73910428 用于本次转账校验", "73910428")]
    [InlineData("OTP", "482910 is your OTP", "482910")]
    public void Extracts_valid_otp_codes(string title, string text, string expected)
    {
        Assert.Equal(expected, OtpExtractor.TryExtractCode(title, text));
    }

    [Theory]
    [InlineData("菜鸟驿站", "您的取件码为 123456，请及时到驿站领取")]
    [InlineData("丰巢快递柜", "验证码：884210，凭此码到快递柜取件")]
    [InlineData("快递通知", "包裹已放入驿站，取件码 55-2-1034")]
    [InlineData("普通消息", "今天下午 1430 开会，房间号 5028")]
    [InlineData("Passcode hint", "Your passcode is secretword")]
    [InlineData(null, null)]
    public void Ignores_parcel_codes_and_non_otp_messages(string? title, string? text)
    {
        Assert.Null(OtpExtractor.TryExtractCode(title, text));
    }
}
