#include <gtest/gtest.h>

#include <cstdlib>

#include <tailgate/cli/Arguments.h>

TEST(Given_Arguments, When_ParsingUp_Then_TailscaleStyleOptionsAreTyped)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"up",
                                                            "--auth-key=file:key.txt",
                                                            "--hostname",
                                                            "workstation",
                                                            "--accept-dns=false",
                                                            "--exit-node",
                                                            "exit-node",
                                                            "--tailgate",
                                                            "https://relay.example.ts.net:10000"});

    EXPECT_TRUE(arguments.SelectedCommand == tailgate::cli::Command::Up);
    EXPECT_TRUE(arguments.Up.AuthKey == "file:key.txt");
    EXPECT_TRUE(arguments.Up.Hostname == "workstation");
    EXPECT_TRUE(!arguments.Up.AcceptDns);
    EXPECT_EQ(arguments.Up.ExitNode, "exit-node");
    EXPECT_EQ(arguments.Up.TailgateUrl, "https://relay.example.ts.net:10000");
    EXPECT_TRUE(arguments.Up.HostnameSet);
    EXPECT_TRUE(arguments.Up.AcceptDnsSet);
    EXPECT_TRUE(arguments.Up.ExitNodeSet);
    EXPECT_TRUE(arguments.Up.TailgateUrlSet);
    EXPECT_FALSE(arguments.Up.Reset);
}

TEST(Given_Arguments, When_ParsingSet_Then_OnlySpecifiedPreferencesArePresent)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"set", "--exit-node", "exit-node"});

    EXPECT_EQ(arguments.SelectedCommand, tailgate::cli::Command::Set);
    EXPECT_FALSE(arguments.Set.Hostname.has_value());
    EXPECT_EQ(arguments.Set.ExitNode, "exit-node");
}

TEST(Given_Arguments, When_ParsingMultipleSetOptions_Then_ChangesAreAtomic)
{
    const auto arguments = tailgate::cli::Arguments::Parse(
        {"set", "--hostname", "workstation", "--exit-node", "exit-node"});

    EXPECT_EQ(arguments.SelectedCommand, tailgate::cli::Command::Set);
    EXPECT_EQ(arguments.Set.Hostname, "workstation");
    EXPECT_EQ(arguments.Set.ExitNode, "exit-node");
}

TEST(Given_Arguments, When_ParsingStatusJson_Then_StatusOptionsAreTyped)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"status", "--json"});

    EXPECT_TRUE(arguments.SelectedCommand == tailgate::cli::Command::Status);
    EXPECT_TRUE(arguments.Status.Json);
}

TEST(Given_Arguments, When_ParsingVerboseStatus_Then_StatusVerbosityIsIndependentOfLogs)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"--verbose=2", "status", "--verbose"});
    EXPECT_TRUE(arguments.Status.Verbose);
    EXPECT_EQ(arguments.Global.Verbosity, 2);
    EXPECT_FALSE(tailgate::cli::Arguments::Parse({"status"}).Status.Verbose);
}

TEST(Given_Arguments, When_VerbosityIsNotSet_Then_DefaultIsZero)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"status"});
    EXPECT_EQ(arguments.Global.Verbosity, 0);
}

TEST(Given_Arguments, When_VerbosityIsSpecified_Then_ValueIsParsed)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"--verbose=2", "status"});
    EXPECT_EQ(arguments.Global.Verbosity, 2);
}

TEST(Given_Arguments, When_LogVerbosityEnvironmentIsSet_Then_ItIsTheDefault)
{
    const char* previous = std::getenv("TS_LOG_VERBOSITY");
    const std::string saved = previous == nullptr ? std::string{} : std::string(previous);
    (void)setenv("TS_LOG_VERBOSITY", "1", 1);
    const auto arguments = tailgate::cli::Arguments::Parse({"status"});
    if (previous == nullptr)
    {
        (void)unsetenv("TS_LOG_VERBOSITY");
    }
    else
    {
        (void)setenv("TS_LOG_VERBOSITY", saved.c_str(), 1);
    }
    EXPECT_EQ(arguments.Global.Verbosity, 1);
}

TEST(Given_Arguments, When_OptionIsUnknown_Then_ParsingFails)
{
    const auto parse = []()
    {
        (void)tailgate::cli::Arguments::Parse({"up", "--definitely-unknown"});
    };

    EXPECT_THROW(parse(), tailgate::cli::ArgumentError);
}

TEST(Given_Arguments, When_ParsingLogout_Then_LogoutIsSelected)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"logout"});

    EXPECT_EQ(arguments.SelectedCommand, tailgate::cli::Command::Logout);
}

TEST(Given_Arguments, When_EphemeralFlagIsUsed_Then_ParsingFails)
{
    const auto parse = []()
    {
        (void)tailgate::cli::Arguments::Parse({"up", "--ephemeral=false"});
    };

    EXPECT_THROW(parse(), tailgate::cli::ArgumentError);
}

TEST(Given_Arguments, When_ParsingPing_Then_TailscaleStyleOptionsAreTyped)
{
    const auto arguments = tailgate::cli::Arguments::Parse(
        {"ping", "peer", "-c", "4", "--timeout", "2", "--until-direct=false"});

    EXPECT_TRUE(arguments.SelectedCommand == tailgate::cli::Command::Ping);
    EXPECT_TRUE(arguments.Ping.Target == "peer");
    EXPECT_TRUE(arguments.Ping.Count == 4);
    EXPECT_TRUE(arguments.Ping.TimeoutSeconds == 2);
    EXPECT_TRUE(!arguments.Ping.UntilDirect);
}

TEST(Given_Arguments, When_ParsingPingWithBareUntilDirect_Then_ItIsEnabled)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"ping", "peer", "--until-direct"});

    EXPECT_TRUE(arguments.SelectedCommand == tailgate::cli::Command::Ping);
    EXPECT_TRUE(arguments.Ping.UntilDirect);
}

TEST(Given_Arguments, When_ParsingFunnel_Then_PortsAndForegroundModeAreTyped)
{
    const auto arguments = tailgate::cli::Arguments::Parse(
        {"funnel", "--tls-terminated-tcp=10000", "tcp://localhost:9000"});

    EXPECT_EQ(arguments.SelectedCommand, tailgate::cli::Command::Funnel);
    EXPECT_EQ(arguments.Funnel.Port, 10000);
    EXPECT_EQ(arguments.Funnel.LocalPort, 9000);
    EXPECT_FALSE(arguments.Funnel.Off);
    EXPECT_FALSE(arguments.Funnel.Background);
}

TEST(Given_Arguments, When_ParsingBackgroundFunnelOff_Then_DisableIsTyped)
{
    const auto arguments =
        tailgate::cli::Arguments::Parse({"funnel", "--tls-terminated-tcp=443", "--bg", "off"});

    EXPECT_EQ(arguments.SelectedCommand, tailgate::cli::Command::Funnel);
    EXPECT_EQ(arguments.Funnel.Port, 443);
    EXPECT_TRUE(arguments.Funnel.Off);
    EXPECT_TRUE(arguments.Funnel.Background);
}

TEST(Given_Arguments, When_ParsingExpose_Then_PortAndBackgroundModeAreTyped)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"expose", "--port=10000", "--bg"});

    EXPECT_EQ(arguments.SelectedCommand, tailgate::cli::Command::Expose);
    EXPECT_EQ(arguments.Expose.Port, 10000);
    EXPECT_TRUE(arguments.Expose.Background);
    EXPECT_FALSE(arguments.Expose.Off);
}

TEST(Given_Arguments, When_ParsingExposeOff_Then_DisableIsTyped)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"expose", "--port=443", "off"});

    EXPECT_EQ(arguments.SelectedCommand, tailgate::cli::Command::Expose);
    EXPECT_EQ(arguments.Expose.Port, 443);
    EXPECT_TRUE(arguments.Expose.Off);
}

TEST(Given_Arguments, When_TailgateUrlIsNotHttps_Then_ParsingFails)
{
    const auto parse = []()
    {
        (void)tailgate::cli::Arguments::Parse({"up", "--tailgate=http://relay.example.com"});
    };

    EXPECT_THROW(parse(), tailgate::cli::ArgumentError);
}

TEST(Given_Arguments, When_ParsingUpWithBareAcceptDns_Then_DnsIsExplicitlyAccepted)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"up", "--accept-dns"});

    EXPECT_TRUE(arguments.Up.AcceptDns);
    EXPECT_TRUE(arguments.Up.AcceptDnsSet);
}

TEST(Given_Arguments, When_ParsingSetWithEmptyTailgateUrl_Then_HostedModeIsExplicitlyDisabled)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"set", "--tailgate="});

    EXPECT_EQ(arguments.SelectedCommand, tailgate::cli::Command::Set);
    EXPECT_TRUE(arguments.Set.TailgateUrl.has_value());
    EXPECT_TRUE(arguments.Set.TailgateUrl->empty());
}

TEST(Given_Arguments, When_ParsingLogoutWithUnsupportedReason_Then_ParsingFails)
{
    const auto parse = []()
    {
        (void)tailgate::cli::Arguments::Parse({"logout", "--reason=test"});
    };

    EXPECT_THROW(parse(), tailgate::cli::ArgumentError);
}

TEST(Given_Arguments, When_FormattingPingHelp_Then_OfficialTsmpDescriptionIsUsed)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"ping", "--help"});

    const bool hasOfficialDescription =
        arguments.HelpOutput.find(
            "do a TSMP-level ping (through WireGuard, but not either host OS stack)") !=
        std::string::npos;

    EXPECT_TRUE(hasOfficialDescription);
}

TEST(Given_Arguments, When_ParsingPingWithTsmpFlag_Then_TsmpIsSelected)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"ping", "peer", "--tsmp"});

    EXPECT_TRUE(arguments.Ping.Tsmp);
}

TEST(Given_Arguments, When_ParsingPingWithoutProtocolFlag_Then_DiscoIsTheDefault)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"ping", "peer"});

    EXPECT_FALSE(arguments.Ping.Tsmp);
}

TEST(Given_Arguments, When_ParsingUpWithQrOptions_Then_PresentationIsTyped)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"up", "--qr", "--qr-format=small"});

    EXPECT_TRUE(arguments.Up.Qr);
    EXPECT_EQ(arguments.Up.QrFormat, "small");
}

TEST(Given_Arguments, When_ParsingSeparatedAcceptDnsValue_Then_ParsingFails)
{
    const auto parse = []()
    {
        (void)tailgate::cli::Arguments::Parse({"up", "--accept-dns", "false"});
    };

    EXPECT_THROW(parse(), tailgate::cli::ArgumentError);
}

TEST(Given_Arguments, When_ParsingShortTailgateUrl_Then_HttpsIsImplied)
{
    const auto arguments =
        tailgate::cli::Arguments::Parse({"up", "--tailgate=relay.example.ts.net:10000"});

    EXPECT_EQ(arguments.Up.TailgateUrl, "https://relay.example.ts.net:10000");
}

TEST(Given_Arguments, When_ParsingSubcommandHelp_Then_OnlySubcommandHelpIsReturned)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"up", "--help"});

    const bool hasUpUsage =
        arguments.HelpOutput.find("USAGE\n  tailgate up [flags]") != std::string::npos;
    const bool hasUpFlag = arguments.HelpOutput.find("--accept-dns") != std::string::npos;
    const bool hasTopLevelCommands = arguments.HelpOutput.find("SUBCOMMANDS") != std::string::npos;

    EXPECT_EQ(arguments.SelectedCommand, tailgate::cli::Command::Help);
    EXPECT_TRUE(hasUpUsage);
    EXPECT_TRUE(hasUpFlag);
    EXPECT_FALSE(hasTopLevelCommands);
}

TEST(Given_Arguments, When_FormattingTopLevelHelp_Then_RegisteredCommandsUseOfficialLayout)
{
    const std::string help = tailgate::cli::Arguments::HelpText();

    const bool hasDescription =
        help.starts_with("The easiest, most secure way to use WireGuard.\n\nUSAGE\n");
    const bool hasUsage =
        help.find("tailgate [flags] <subcommand> [command flags]") != std::string::npos;
    const bool hasRegisteredCommand =
        help.find("\n  up ") != std::string::npos &&
        help.find("Connect to Tailscale, logging in if needed") != std::string::npos;

    EXPECT_TRUE(hasDescription);
    EXPECT_TRUE(hasUsage);
    EXPECT_TRUE(hasRegisteredCommand);
}

TEST(Given_Arguments, When_ParsingUnsupportedQrFormat_Then_ParsingFails)
{
    const auto parse = []()
    {
        (void)tailgate::cli::Arguments::Parse({"up", "--qr-format=punch-card"});
    };

    EXPECT_THROW(parse(), tailgate::cli::ArgumentError);
}

TEST(Given_Arguments, When_ParsingUpResetWithoutPreferences_Then_DefaultsAreExplicitlyRequested)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"up", "--reset"});

    EXPECT_EQ(arguments.SelectedCommand, tailgate::cli::Command::Up);
    EXPECT_TRUE(arguments.Up.Reset);
    EXPECT_FALSE(arguments.Up.HostnameSet);
    EXPECT_FALSE(arguments.Up.AcceptDnsSet);
    EXPECT_FALSE(arguments.Up.ExitNodeSet);
    EXPECT_FALSE(arguments.Up.TailgateUrlSet);
}

TEST(Given_Arguments, When_ParsingDaemonAndGlobalEmbeddedFlags_Then_OptionsAreTyped)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"--statedir",
                                                            "/var/lib/tailgate",
                                                            "--rundir",
                                                            "/run/tailgate",
                                                            "--socket",
                                                            "/run/tailgate/tailscaled.sock",
                                                            "--state=mem:",
                                                            "--ca-bundle",
                                                            "/etc/tailgate/ca.pem",
                                                            "--udp-buffer-kb",
                                                            "512",
                                                            "daemon",
                                                            "--accept-dns=false",
                                                            "--auth-key=tskey-auth-123"});

    EXPECT_EQ(arguments.SelectedCommand, tailgate::cli::Command::Daemon);
    EXPECT_EQ(arguments.Global.StateDir, "/var/lib/tailgate");
    EXPECT_EQ(arguments.Global.RunDir, "/run/tailgate");
    EXPECT_EQ(arguments.Global.SocketPath, "/run/tailgate/tailscaled.sock");
    EXPECT_EQ(arguments.Global.State, "mem:");
    EXPECT_EQ(arguments.Global.CaBundle, "/etc/tailgate/ca.pem");
    EXPECT_EQ(arguments.Global.UdpBufferKb, 512);
    EXPECT_TRUE(arguments.Up.Foreground);
    EXPECT_FALSE(arguments.Up.AcceptDns);
    EXPECT_TRUE(arguments.Up.AcceptDnsSet);
    EXPECT_EQ(arguments.Up.AuthKey, "tskey-auth-123");
}

TEST(Given_Arguments, When_ParsingUpForeground_Then_ForegroundFlagIsSet)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"up", "--foreground"});

    EXPECT_EQ(arguments.SelectedCommand, tailgate::cli::Command::Up);
    EXPECT_TRUE(arguments.Up.Foreground);
}

TEST(Given_Arguments, When_ParsingShieldsUpLoginServerAndTags_Then_OptionsAreTyped)
{
    const auto arguments = tailgate::cli::Arguments::Parse({"up",
                                                            "--shields-up",
                                                            "--login-server=https://hs.example.com:8443",
                                                            "--advertise-tags=tag:edge,tag:gateway"});

    EXPECT_EQ(arguments.SelectedCommand, tailgate::cli::Command::Up);
    EXPECT_TRUE(arguments.Up.ShieldsUp);
    EXPECT_TRUE(arguments.Up.ShieldsUpSet);
    EXPECT_EQ(arguments.Up.LoginServer, "https://hs.example.com:8443");
    EXPECT_TRUE(arguments.Up.LoginServerSet);
    EXPECT_EQ(arguments.Up.AdvertiseTags, (std::vector<std::string>{"tag:edge", "tag:gateway"}));
    EXPECT_TRUE(arguments.Up.AdvertiseTagsSet);
}

TEST(Given_Arguments, When_ParsingSetWithHeadscaleAndClearValues_Then_EmptyResetsPreserved)
{
    const auto arguments = tailgate::cli::Arguments::Parse(
        {"set", "--shields-up", "--login-server=", "--advertise-tags="});

    EXPECT_EQ(arguments.SelectedCommand, tailgate::cli::Command::Set);
    EXPECT_EQ(arguments.Set.ShieldsUp, true);
    EXPECT_EQ(arguments.Set.LoginServer, std::optional<std::string>(""));
    EXPECT_EQ(arguments.Set.AdvertiseTags,
              std::optional<std::vector<std::string>>(std::vector<std::string>{}));
}

TEST(Given_Arguments, When_AdvertiseTagsMissingTagPrefix_Then_ParsingFails)
{
    EXPECT_THROW((void)tailgate::cli::Arguments::Parse({"up", "--advertise-tags=server"}),
                 tailgate::cli::ArgumentError);
}

TEST(Given_Arguments, When_ParsingIpWhoIsAndNetcheck_Then_DiagnosticCommandsAreTyped)
{
    const auto ipArgs = tailgate::cli::Arguments::Parse({"ip", "-1", "-4", "router"});
    EXPECT_EQ(ipArgs.SelectedCommand, tailgate::cli::Command::Ip);
    EXPECT_TRUE(ipArgs.Ip.One);
    EXPECT_TRUE(ipArgs.Ip.Four);
    EXPECT_FALSE(ipArgs.Ip.Six);
    EXPECT_EQ(ipArgs.Ip.Peer, "router");

    EXPECT_THROW((void)tailgate::cli::Arguments::Parse({"ip", "-4", "-6"}),
                 tailgate::cli::ArgumentError);

    const auto whoisArgs = tailgate::cli::Arguments::Parse({"whois", "--json", "100.64.0.2:8080"});
    EXPECT_EQ(whoisArgs.SelectedCommand, tailgate::cli::Command::WhoIs);
    EXPECT_TRUE(whoisArgs.WhoIs.Json);
    EXPECT_EQ(whoisArgs.WhoIs.Target, "100.64.0.2:8080");

    const auto netcheckArgs =
        tailgate::cli::Arguments::Parse({"netcheck", "--verbose", "--json"});
    EXPECT_EQ(netcheckArgs.SelectedCommand, tailgate::cli::Command::Netcheck);
    EXPECT_TRUE(netcheckArgs.Netcheck.Verbose);
    EXPECT_TRUE(netcheckArgs.Netcheck.Json);
}

TEST(Given_Arguments, When_ParsingRouterAndGatewayFlags_Then_UpAndSetOptionsAreTyped)
{
    const auto upArgs = tailgate::cli::Arguments::Parse({"up",
                                                         "--advertise-routes=10.0.0.0/24,fd00::/64",
                                                         "--advertise-exit-node",
                                                         "--accept-routes=false",
                                                         "--snat-subnet-routes=false",
                                                         "--exit-node-allow-lan-access"});
    EXPECT_EQ(upArgs.SelectedCommand, tailgate::cli::Command::Up);
    EXPECT_EQ(upArgs.Up.AdvertiseRoutes, (std::vector<std::string>{"10.0.0.0/24", "fd00::/64"}));
    EXPECT_TRUE(upArgs.Up.AdvertiseRoutesSet);
    EXPECT_TRUE(upArgs.Up.AdvertiseExitNode);
    EXPECT_TRUE(upArgs.Up.AdvertiseExitNodeSet);
    EXPECT_FALSE(upArgs.Up.AcceptRoutes);
    EXPECT_TRUE(upArgs.Up.AcceptRoutesSet);
    EXPECT_FALSE(upArgs.Up.SnatSubnetRoutes);
    EXPECT_TRUE(upArgs.Up.SnatSubnetRoutesSet);
    EXPECT_TRUE(upArgs.Up.ExitNodeAllowLanAccess);
    EXPECT_TRUE(upArgs.Up.ExitNodeAllowLanAccessSet);

    const auto setArgs = tailgate::cli::Arguments::Parse(
        {"set", "--advertise-routes=", "--advertise-exit-node=false", "--accept-routes"});
    EXPECT_EQ(setArgs.SelectedCommand, tailgate::cli::Command::Set);
    EXPECT_EQ(setArgs.Set.AdvertiseRoutes,
              std::optional<std::vector<std::string>>(std::vector<std::string>{}));
    EXPECT_EQ(setArgs.Set.AdvertiseExitNode, false);
    EXPECT_EQ(setArgs.Set.AcceptRoutes, true);

    EXPECT_THROW((void)tailgate::cli::Arguments::Parse({"up", "--advertise-routes=not-a-cidr"}),
                 tailgate::cli::ArgumentError);
}

TEST(Given_Arguments, When_ParsingPhase3UserspaceSshAndServeFlags_Then_OptionsAreTyped)
{
    const auto proxyUp = tailgate::cli::Arguments::Parse(
        {"--tun=userspace-networking",
         "--socks5-server=127.0.0.1:1080",
         "--outbound-http-proxy-listen=127.0.0.1:8080",
         "up",
         "--ssh"});
    EXPECT_EQ(proxyUp.SelectedCommand, tailgate::cli::Command::Up);
    EXPECT_EQ(proxyUp.Global.Tun, "userspace-networking");
    EXPECT_EQ(proxyUp.Global.Socks5Server, "127.0.0.1:1080");
    EXPECT_EQ(proxyUp.Global.OutboundHttpProxyListen, "127.0.0.1:8080");
    EXPECT_TRUE(proxyUp.Up.Ssh);
    EXPECT_TRUE(proxyUp.Up.SshSet);

    const auto setSsh = tailgate::cli::Arguments::Parse({"set", "--ssh=false"});
    EXPECT_EQ(setSsh.SelectedCommand, tailgate::cli::Command::Set);
    EXPECT_EQ(setSsh.Set.Ssh, false);

    const auto serveBg =
        tailgate::cli::Arguments::Parse({"serve", "--bg", "--http=8080", "http://127.0.0.1:3000"});
    EXPECT_EQ(serveBg.SelectedCommand, tailgate::cli::Command::Serve);
    EXPECT_TRUE(serveBg.Serve.Background);
    EXPECT_EQ(serveBg.Serve.Port, 8080);
    EXPECT_EQ(serveBg.Serve.Target, "http://127.0.0.1:3000");
    EXPECT_FALSE(serveBg.Serve.Off);

    const auto serveOff = tailgate::cli::Arguments::Parse({"serve", "--http=8080", "off"});
    EXPECT_EQ(serveOff.SelectedCommand, tailgate::cli::Command::Serve);
    EXPECT_TRUE(serveOff.Serve.Off);
    EXPECT_EQ(serveOff.Serve.Port, 8080);
}

TEST(Given_Arguments, When_ParsingHealthAndMetricsCommands_Then_FlagsAndCommandSelect)
{
    const auto healthDefault = tailgate::cli::Arguments::Parse({"health"});
    EXPECT_EQ(healthDefault.SelectedCommand, tailgate::cli::Command::Health);
    EXPECT_FALSE(healthDefault.Health.Json);

    const auto healthJson =
        tailgate::cli::Arguments::Parse({"--socket=/run/tailgate/custom.sock", "health", "--json"});
    EXPECT_EQ(healthJson.SelectedCommand, tailgate::cli::Command::Health);
    EXPECT_EQ(healthJson.Global.SocketPath, "/run/tailgate/custom.sock");
    EXPECT_TRUE(healthJson.Health.Json);

    const auto metrics = tailgate::cli::Arguments::Parse({"metrics"});
    EXPECT_EQ(metrics.SelectedCommand, tailgate::cli::Command::Metrics);
}

TEST(Given_Arguments, When_ParsingVersionExitNodeListAndBugReport_Then_CommandsSelect)
{
    const auto version = tailgate::cli::Arguments::Parse({"version"});
    EXPECT_EQ(version.SelectedCommand, tailgate::cli::Command::Version);
    EXPECT_FALSE(version.Version.Json);

    const auto versionJson = tailgate::cli::Arguments::Parse({"version", "--json"});
    EXPECT_EQ(versionJson.SelectedCommand, tailgate::cli::Command::Version);
    EXPECT_TRUE(versionJson.Version.Json);

    const auto exitNodeList = tailgate::cli::Arguments::Parse({"exit-node", "list"});
    EXPECT_EQ(exitNodeList.SelectedCommand, tailgate::cli::Command::ExitNodeList);
    EXPECT_FALSE(exitNodeList.ExitNodeList.Json);

    const auto exitNodeListJson =
        tailgate::cli::Arguments::Parse({"exit-node", "list", "--json"});
    EXPECT_EQ(exitNodeListJson.SelectedCommand, tailgate::cli::Command::ExitNodeList);
    EXPECT_TRUE(exitNodeListJson.ExitNodeList.Json);

    const auto bugreport = tailgate::cli::Arguments::Parse({"bugreport"});
    EXPECT_EQ(bugreport.SelectedCommand, tailgate::cli::Command::BugReport);
}

TEST(Given_Arguments, When_ParsingSwitchCommand_Then_ProfileOrListIsValidated)
{
    const auto listProfiles = tailgate::cli::Arguments::Parse({"switch", "--list", "--json"});
    EXPECT_EQ(listProfiles.SelectedCommand, tailgate::cli::Command::Switch);
    EXPECT_TRUE(listProfiles.Switch.List);
    EXPECT_TRUE(listProfiles.Switch.Json);

    const auto switchWork = tailgate::cli::Arguments::Parse({"switch", "work"});
    EXPECT_EQ(switchWork.SelectedCommand, tailgate::cli::Command::Switch);
    EXPECT_FALSE(switchWork.Switch.List);
    EXPECT_EQ(switchWork.Switch.Profile, "work");

    EXPECT_THROW((void)tailgate::cli::Arguments::Parse({"switch"}),
                 tailgate::cli::ArgumentError);
    EXPECT_THROW((void)tailgate::cli::Arguments::Parse({"switch", "--list", "work"}),
                 tailgate::cli::ArgumentError);
}

TEST(Given_Arguments, When_ParsingServeHttpsAndCertCommands_Then_OptionsAreValidated)
{
    const auto serveHttps =
        tailgate::cli::Arguments::Parse({"serve", "--https=8443", "--bg", "8080"});
    EXPECT_EQ(serveHttps.SelectedCommand, tailgate::cli::Command::Serve);
    EXPECT_TRUE(serveHttps.Serve.Tls);
    EXPECT_EQ(serveHttps.Serve.Port, 8443);
    EXPECT_TRUE(serveHttps.Serve.Background);
    EXPECT_EQ(serveHttps.Serve.Target, "8080");

    EXPECT_THROW(
        (void)tailgate::cli::Arguments::Parse({"serve", "--http=80", "--https=443", "8080"}),
        tailgate::cli::ArgumentError);

    const auto certDefault = tailgate::cli::Arguments::Parse({"cert", "Node.Example.ts.net."});
    EXPECT_EQ(certDefault.SelectedCommand, tailgate::cli::Command::Cert);
    EXPECT_EQ(certDefault.Cert.Domain, "node.example.ts.net");
    EXPECT_EQ(certDefault.Cert.CertFile, "node.example.ts.net.crt");
    EXPECT_EQ(certDefault.Cert.KeyFile, "node.example.ts.net.key");
    EXPECT_EQ(certDefault.Cert.MinValidityHours, 720);

    const auto certCustom = tailgate::cli::Arguments::Parse({"cert",
                                                             "--cert-file=/tmp/node.crt",
                                                             "--key-file=-",
                                                             "--min-validity=7d",
                                                             "node.example.ts.net"});
    EXPECT_EQ(certCustom.Cert.CertFile, "/tmp/node.crt");
    EXPECT_EQ(certCustom.Cert.KeyFile, "-");
    EXPECT_EQ(certCustom.Cert.MinValidityHours, 168);

    EXPECT_THROW((void)tailgate::cli::Arguments::Parse({"cert"}), tailgate::cli::ArgumentError);
    EXPECT_THROW(
        (void)tailgate::cli::Arguments::Parse({"cert", "--min-validity=bad", "node.example.ts.net"}),
        tailgate::cli::ArgumentError);
}

TEST(Given_Arguments, When_ParsingNcCommand_Then_TargetPortAndProxyAreValidated)
{
    const auto ncDirect = tailgate::cli::Arguments::Parse({"nc", "web.example.ts.net", "8080"});
    EXPECT_EQ(ncDirect.SelectedCommand, tailgate::cli::Command::Nc);
    EXPECT_EQ(ncDirect.Nc.Target, "web.example.ts.net");
    EXPECT_EQ(ncDirect.Nc.Port, 8080);
    EXPECT_TRUE(ncDirect.Nc.Socks5Server.empty());

    const auto ncProxy = tailgate::cli::Arguments::Parse(
        {"nc", "--socks5-server=127.0.0.1:1055", "100.64.0.2", "22"});
    EXPECT_EQ(ncProxy.SelectedCommand, tailgate::cli::Command::Nc);
    EXPECT_EQ(ncProxy.Nc.Socks5Server, "127.0.0.1:1055");
    EXPECT_EQ(ncProxy.Nc.Target, "100.64.0.2");
    EXPECT_EQ(ncProxy.Nc.Port, 22);

    EXPECT_THROW((void)tailgate::cli::Arguments::Parse({"nc", "web"}),
                 tailgate::cli::ArgumentError);
    EXPECT_THROW((void)tailgate::cli::Arguments::Parse({"nc", "web", "70000"}),
                 tailgate::cli::ArgumentError);
}

TEST(Given_Arguments, When_ParsingSshCommand_Then_UserHostCommandAndProxyAreParsed)
{
    const auto sshSimple = tailgate::cli::Arguments::Parse({"ssh", "web"});
    EXPECT_EQ(sshSimple.SelectedCommand, tailgate::cli::Command::Ssh);
    EXPECT_EQ(sshSimple.Ssh.Target, "web");
    EXPECT_TRUE(sshSimple.Ssh.Username.empty());
    EXPECT_TRUE(sshSimple.Ssh.Command.empty());

    const auto sshExec = tailgate::cli::Arguments::Parse(
        {"ssh", "--socks5-server=127.0.0.1:1055", "ops@web.example.ts.net", "uname", "-a"});
    EXPECT_EQ(sshExec.SelectedCommand, tailgate::cli::Command::Ssh);
    EXPECT_EQ(sshExec.Ssh.Socks5Server, "127.0.0.1:1055");
    EXPECT_EQ(sshExec.Ssh.Username, "ops");
    EXPECT_EQ(sshExec.Ssh.Target, "web.example.ts.net");
    EXPECT_EQ(sshExec.Ssh.Command, "uname -a");

    EXPECT_THROW((void)tailgate::cli::Arguments::Parse({"ssh", "@web"}),
                 tailgate::cli::ArgumentError);
}

TEST(Given_Arguments, When_InvokedAsTailscaledOrDropInFlags_Then_GoClientOptionsAreAccepted)
{
    EXPECT_TRUE(tailgate::cli::Arguments::IsDaemonBinaryName("tailscaled"));
    EXPECT_TRUE(tailgate::cli::Arguments::IsDaemonBinaryName("/usr/sbin/tailscaled"));
    EXPECT_FALSE(tailgate::cli::Arguments::IsDaemonBinaryName("/usr/bin/tailscale"));
    EXPECT_FALSE(tailgate::cli::Arguments::IsDaemonBinaryName("/usr/bin/tailgate"));

    const auto daemonDefault = tailgate::cli::Arguments::Parse(
        {"--state=/var/lib/tailscale/tailscaled.state",
         "--socket=/var/run/tailscale/tailscaled.sock",
         "--port=41641",
         "--no-logs-no-support"},
        true);
    EXPECT_EQ(daemonDefault.SelectedCommand, tailgate::cli::Command::Daemon);
    EXPECT_EQ(daemonDefault.Global.State, "/var/lib/tailscale/tailscaled.state");
    EXPECT_EQ(daemonDefault.Global.SocketPath, "/var/run/tailscale/tailscaled.sock");
    EXPECT_EQ(daemonDefault.Global.Port, 41641);

    const auto daemonVersion = tailgate::cli::Arguments::Parse({"--version"}, true);
    EXPECT_EQ(daemonVersion.SelectedCommand, tailgate::cli::Command::Version);

    const auto daemonCleanup = tailgate::cli::Arguments::Parse({"--cleanup"}, true);
    EXPECT_EQ(daemonCleanup.SelectedCommand, tailgate::cli::Command::Cleanup);

    const auto loginCmd = tailgate::cli::Arguments::Parse(
        {"login", "--accept-dns=false", "--timeout=10m", "--qr"});
    EXPECT_EQ(loginCmd.SelectedCommand, tailgate::cli::Command::Login);
    EXPECT_TRUE(loginCmd.Up.AcceptDnsSet);
    EXPECT_FALSE(loginCmd.Up.AcceptDns);
    EXPECT_EQ(loginCmd.Up.TimeoutSeconds, 600);
    EXPECT_TRUE(loginCmd.Up.Qr);

    const auto upTimeout = tailgate::cli::Arguments::Parse({"up", "--timeout=1h30m"});
    EXPECT_EQ(upTimeout.SelectedCommand, tailgate::cli::Command::Up);
    EXPECT_EQ(upTimeout.Up.TimeoutSeconds, 5400);

    EXPECT_THROW((void)tailgate::cli::Arguments::Parse({"login", "--timeout=bad"}),
                 tailgate::cli::ArgumentError);
    EXPECT_THROW((void)tailgate::cli::Arguments::Parse({"--port=70000"}, true),
                 tailgate::cli::ArgumentError);

    const auto setAcceptDns = tailgate::cli::Arguments::Parse({"set", "--accept-dns=false"});
    EXPECT_EQ(setAcceptDns.SelectedCommand, tailgate::cli::Command::Set);
    ASSERT_TRUE(setAcceptDns.Set.AcceptDns.has_value());
    EXPECT_FALSE(*setAcceptDns.Set.AcceptDns);

    const auto upAuthkey =
        tailgate::cli::Arguments::Parse({"up", "--authkey=tskey-auth-123", "--accept-dns=false"});
    EXPECT_EQ(upAuthkey.SelectedCommand, tailgate::cli::Command::Up);
    EXPECT_EQ(upAuthkey.Up.AuthKey, "tskey-auth-123");
    EXPECT_TRUE(upAuthkey.Up.AcceptDnsSet);
    EXPECT_FALSE(upAuthkey.Up.AcceptDns);
}
