using FileNet.Api.Constants;
using FileNet.Api.Core;
using FileNet.Api.Exception;
using FileNet.Api.Security;
using FileNet.Api.Util;
using Microsoft.Web.Services3.Security.Tokens;
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;

namespace FileNetUserLoader
{
    internal class Program
    {
        private static void Main(string[] args)
        {
            string uri = GetAppSetting("Uri", "http://fnServer:9080/wsi/FNCEWS40MTOM");
            string username = GetAppSetting("Username", "fnUsername");
            string password = GetAppSetting("Password", "fnPassword");
            string realmName = GetAppSetting("RealmName", "EntraID");
            string groupName = GetAppSetting("GroupName", "externalUsers");
            string csv = args.Length > 0 ? args[0] : GetAppSetting("CsvPath", "users.csv");
            string csvPath = ResolveCsvPath(csv);
            if (csvPath == null)
            {
                Console.WriteLine("CSV file not found. Looked for: " + csv);
                Console.WriteLine("Pass a full path as first argument, or place users.csv in the project folder or output folder.");
                return;
            }

            IConnection connection = Factory.Connection.GetConnection(uri);

            SecurityToken previousToken = null;

            UserContext.SetThreadSecurityToken(
                new UsernameToken(username, password, PasswordOption.SendPlainText));

            try
            {
                IDomain domain = Factory.Domain.FetchInstance(connection, null, null);
                IRealm realm = Factory.Realm.FetchInstance(connection, realmName, null);
                ICmLocalGroup localGroup = Factory.CmLocalGroup.FetchInstance(domain, groupName, null);

                Console.WriteLine("Using realm: " + realm.Name);

                foreach (string line in File.ReadLines(csvPath))
                {
                    if (line.StartsWith("UserName", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string[] parts = line.Split(',');
                    if (parts.Length < 1)
                    {
                        continue;
                    }

                    string userName = parts[0].Trim();
                    string displayName = parts.Length > 1 ? parts[1].Trim() : userName;

                    AddUserToGroupIfExists(connection, domain, realm, localGroup, userName, displayName);
                }
            }
            finally
            {
                UserContext.SetThreadSecurityToken(previousToken);
            }
        }

        private static string ResolveCsvPath(string csv)
        {
            if (Path.IsPathRooted(csv) && File.Exists(csv))
            {
                return csv;
            }

            string currentDirectoryPath = Path.Combine(Environment.CurrentDirectory, csv);
            if (File.Exists(currentDirectoryPath))
            {
                return currentDirectoryPath;
            }

            string baseDirectoryPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, csv);
            if (File.Exists(baseDirectoryPath))
            {
                return baseDirectoryPath;
            }

            string projectDirectoryPath = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "..", "..", csv));
            if (File.Exists(projectDirectoryPath))
            {
                return projectDirectoryPath;
            }

            return null;
        }

        private static string GetAppSetting(string key, string fallback)
        {
            string configPath = AppDomain.CurrentDomain.SetupInformation.ConfigurationFile;
            if (!File.Exists(configPath))
            {
                return fallback;
            }

            try
            {
                XDocument config = XDocument.Load(configPath);
                XElement root = config.Root;
                if (root == null)
                {
                    return fallback;
                }

                XElement appSettings = root.Element("appSettings");
                if (appSettings == null)
                {
                    return fallback;
                }

                foreach (XElement add in appSettings.Elements("add"))
                {
                    XAttribute name = add.Attribute("key");
                    if (name == null || !string.Equals(name.Value, key, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    XAttribute value = add.Attribute("value");
                    if (value != null && !string.IsNullOrWhiteSpace(value.Value))
                    {
                        return value.Value;
                    }
                }
            }
            catch
            {
            }

            return fallback;
        }

        private static void AddUserToGroupIfExists(
            IConnection connection,
            IDomain domain,
            IRealm realm,
            ICmLocalGroup localGroup,
            string userName,
            string displayName)
        {
            try
            {
                IUser user = ResolveUserPrincipal(connection, realm, userName);
                ICmManagedUser managedUser = null;
                try
                {
                    managedUser = EnsureManagedUser(domain, realm, userName, displayName, user);
                }
                catch (EngineRuntimeException ex)
                {
                    if (user == null)
                    {
                        Console.WriteLine("Unable to create/find MUR user: " + userName + " - " + ex.Message);
                        return;
                    }

                    Console.WriteLine("MUR user ensure warning for " + userName + ": " + ex.Message);
                }

                if (managedUser == null && user == null)
                {
                    Console.WriteLine("Unable to create/find MUR user: " + userName);
                    return;
                }

                if (user == null)
                {
                    user = ResolveUserPrincipal(connection, realm, userName);
                }

                if (user == null)
                {
                    Console.WriteLine("Created MUR user but skipped group add (no security principal found): " + userName);
                    return;
                }

                if (IsUserAlreadyInGroup(localGroup, user))
                {
                    Console.WriteLine("Already in group: " + displayName + " (" + userName + ")");
                    return;
                }

                ICmLocalGroupMember member = Factory.CmLocalGroupMember.CreateInstance();
                member.MemberPrincipal = user;
                localGroup.GroupMembers.Add(member);
                try
                {
                    localGroup.Save(RefreshMode.REFRESH);
                }
                catch (EngineRuntimeException ex)
                {
                    if (ex.Message.IndexOf("uniqueness", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        ex.Message.IndexOf("already", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        ex.Message.IndexOf("duplicate", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        ex.Message.IndexOf("unique index", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        if (IsUserAlreadyInGroup(localGroup, user))
                        {
                            Console.WriteLine("Already in group: " + displayName + " (" + userName + ")");
                            return;
                        }
                    }

                    throw;
                }

                Console.WriteLine("Added: " + displayName + " (" + userName + ")");
            }
            catch (EngineRuntimeException ex)
            {
                Console.WriteLine("Failed for " + userName + ": " + ex.Message);
            }
        }

        private static IUser ResolveUserPrincipal(IConnection connection, IRealm realm, string userName)
        {
            IUser user = FindUserInRealm(realm, userName);
            if (user != null)
            {
                return user;
            }

            string shortName = GetShortNameCandidate(userName);
            if (!string.IsNullOrWhiteSpace(shortName) &&
                !string.Equals(shortName, userName, StringComparison.OrdinalIgnoreCase))
            {
                user = FindUserInRealm(realm, shortName);
                if (user != null)
                {
                    return user;
                }
            }

            user = TryFetchUser(connection, userName);
            if (user != null)
            {
                return user;
            }

            if (!string.IsNullOrWhiteSpace(shortName) &&
                !string.Equals(shortName, userName, StringComparison.OrdinalIgnoreCase))
            {
                user = TryFetchUser(connection, shortName);
                if (user != null)
                {
                    return user;
                }
            }

            user = TryGetUserReference(connection, userName);
            if (user != null)
            {
                return user;
            }

            if (!string.IsNullOrWhiteSpace(shortName) &&
                !string.Equals(shortName, userName, StringComparison.OrdinalIgnoreCase))
            {
                return TryGetUserReference(connection, shortName);
            }

            return null;
        }

        private static IUser FindUserInRealm(IRealm realm, string userName)
        {
            IUser user = FindUserInRealm(realm, userName, PrincipalSearchAttribute.SHORT_NAME, PrincipalSearchType.EXACT, 50);
            if (user != null)
            {
                return user;
            }

            user = FindUserInRealm(realm, userName, PrincipalSearchAttribute.DISPLAY_NAME, PrincipalSearchType.EXACT, 50);
            if (user != null)
            {
                return user;
            }

            return null;
        }

        private static IUser FindUserInRealm(
            IRealm realm,
            string userName,
            PrincipalSearchAttribute attribute,
            PrincipalSearchType searchType,
            int maxResults)
        {
            var users = realm.FindUsers(
                userName,
                searchType,
                attribute,
                PrincipalSearchSortType.NONE,
                maxResults,
                null);

            foreach (object item in users)
            {
                IUser user = item as IUser;
                if (user == null)
                {
                    continue;
                }

                string shortName = TryGetUserValue(() => user.ShortName);
                string name = TryGetUserValue(() => user.Name);
                string email = TryGetUserValue(() => user.Email);
                string displayName = TryGetUserValue(() => user.DisplayName);

                if (string.Equals(shortName, userName, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(name, userName, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(email, userName, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(displayName, userName, StringComparison.OrdinalIgnoreCase))
                {
                    return user;
                }
            }

            return null;
        }

        private static bool IsUserAlreadyInGroup(ICmLocalGroup localGroup, IUser targetUser)
        {
            string targetId = TryGetUserValue(() => targetUser.Id);
            string targetName = TryGetUserValue(() => targetUser.Name);
            string targetShortName = TryGetUserValue(() => targetUser.ShortName);
            string targetEmail = TryGetUserValue(() => targetUser.Email);

            foreach (object item in localGroup.GroupMembers)
            {
                ICmLocalGroupMember member = item as ICmLocalGroupMember;
                if (member == null)
                {
                    continue;
                }

                IUser memberUser = member.MemberPrincipal as IUser;
                if (memberUser == null)
                {
                    continue;
                }

                string memberId = TryGetUserValue(() => memberUser.Id);
                string memberName = TryGetUserValue(() => memberUser.Name);
                string memberShortName = TryGetUserValue(() => memberUser.ShortName);
                string memberEmail = TryGetUserValue(() => memberUser.Email);

                if ((!string.IsNullOrWhiteSpace(targetId) && string.Equals(targetId, memberId, StringComparison.OrdinalIgnoreCase)) ||
                    (!string.IsNullOrWhiteSpace(targetName) && string.Equals(targetName, memberName, StringComparison.OrdinalIgnoreCase)) ||
                    (!string.IsNullOrWhiteSpace(targetShortName) && string.Equals(targetShortName, memberShortName, StringComparison.OrdinalIgnoreCase)) ||
                    (!string.IsNullOrWhiteSpace(targetEmail) && string.Equals(targetEmail, memberEmail, StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }

            return false;
        }

        private static IUser TryFetchUser(IConnection connection, string userName)
        {
            try
            {
                return Factory.User.FetchInstance(connection, userName, null);
            }
            catch (EngineRuntimeException)
            {
                return null;
            }
        }

        private static IUser TryGetUserReference(IConnection connection, string userName)
        {
            try
            {
                return Factory.User.GetInstance(connection, userName);
            }
            catch (EngineRuntimeException)
            {
                return null;
            }
        }

        private static string GetShortNameCandidate(string userName)
        {
            int at = userName.IndexOf('@');
            if (at > 0)
            {
                return userName.Substring(0, at);
            }

            return userName;
        }

        private static ICmManagedUser EnsureManagedUser(
            IDomain domain,
            IRealm realm,
            string userName,
            string displayName,
            IUser user)
        {
            try
            {
                return Factory.CmManagedUser.FetchInstance(domain, userName, null);
            }
            catch (EngineRuntimeException)
            {
                if (user != null)
                {
                    try
                    {
                        return Factory.CmManagedUser.FetchInstance(user, null);
                    }
                    catch (EngineRuntimeException)
                    {
                    }
                }

                string principalId = user == null ? null : TryGetUserValue(() => user.Id);
                Id managedUserId;
                if (!TryBuildId(principalId, out managedUserId))
                {
                    managedUserId = BuildManagedUserId(realm.Name, userName);
                }

                try
                {
                    return Factory.CmManagedUser.FetchInstance(domain, managedUserId, null);
                }
                catch (EngineRuntimeException)
                {
                }

                ICmManagedUser managedUser = Factory.CmManagedUser.CreateInstance(domain, managedUserId);
                managedUser.Realm = realm;
                managedUser.DisplayName = displayName;

                string resolvedEmail = user == null ? null : TryGetUserValue(() => user.Email);
                if (string.IsNullOrWhiteSpace(resolvedEmail) && userName.Contains("@"))
                {
                    resolvedEmail = userName;
                }
                if (string.IsNullOrWhiteSpace(resolvedEmail))
                {
                    resolvedEmail = userName + "@managed.local";
                }
                managedUser.Email = resolvedEmail;

                try
                {
                    managedUser.Save(RefreshMode.REFRESH);
                    return managedUser;
                }
                catch (EngineRuntimeException)
                {
                    if (user != null)
                    {
                        try
                        {
                            return Factory.CmManagedUser.FetchInstance(user, null);
                        }
                        catch (EngineRuntimeException)
                        {
                        }
                    }

                    return Factory.CmManagedUser.FetchInstance(domain, managedUserId, null);
                }
            }
        }

        private static bool TryBuildId(string value, out Id id)
        {
            id = null;
            if (string.IsNullOrWhiteSpace(value))
            {
                return false;
            }

            Guid parsed;
            if (!Guid.TryParse(value, out parsed))
            {
                return false;
            }

            id = new Id(parsed);
            return true;
        }

        private static string TryGetUserValue(Func<string> getter)
        {
            try
            {
                return getter();
            }
            catch
            {
                return null;
            }
        }

        private static Id BuildManagedUserId(string realmName, string userName)
        {
            Guid parsed;
            if (Guid.TryParse(userName, out parsed))
            {
                return new Id(parsed);
            }

            string seed = (realmName ?? string.Empty).ToUpperInvariant() + "|" + (userName ?? string.Empty).ToUpperInvariant();
            byte[] bytes = Encoding.UTF8.GetBytes(seed);
            using (MD5 md5 = MD5.Create())
            {
                byte[] hash = md5.ComputeHash(bytes);
                return new Id(new Guid(hash));
            }
        }
    }
}
