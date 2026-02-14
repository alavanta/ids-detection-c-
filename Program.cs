namespace ids_detection_system
{
    class Program
    {
        static string[] blacklistedIPs = { "192.168.1.50", "10.0.0.66", "172.16.0.5", "8.8.8.8" };

        static string[,] securityLogs = new string[100, 3]; 
        
        static int logCount = 0; 

        static void Main(string[] args)
        {
            bool isRunning = true;

            while (isRunning)
            {
                ShowMenu(); 

                Console.Write("Select option (1-4): ");
                string choice = Console.ReadLine();

                switch (choice)
                {
                    case "1":
                        InputNewLog();
                        break;
                    case "2":
                        ViewSortedLogs();
                        break;
                    case "3":
                        CheckBlacklist();
                        break;
                    case "4":
                        isRunning = false;
                        Console.WriteLine("System Shutting Down...");
                        break;
                    default:
                        Console.WriteLine("Invalid option!");
                        break;
                }
                
                if (isRunning)
                {
                    Console.WriteLine("\nPress Enter to continue...");
                    Console.ReadLine();
                }
            }
        }

        static void ShowMenu()
        {
            Console.Clear();
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("=== CYBER SECURITY INTEL SYSTEM ===");
            Console.ResetColor();
            Console.WriteLine($"Current Logs in Memory: {logCount}");
            Console.WriteLine("1. Add New Threat Log");
            Console.WriteLine("2. Analyze & Sort Logs (Highest Risk First)");
            Console.WriteLine("3. Check IP against Blacklist");
            Console.WriteLine("4. Exit");
            Console.WriteLine("-----------------------------------");
        }

        static void InputNewLog()
        {
            if (logCount >= 100)
            {
                Console.WriteLine("Memory Full! Cannot add more logs.");
                return;
            }

            Console.WriteLine("\n--- NEW ENTRY ---");
            Console.Write("Enter Source IP: ");
            string ip = Console.ReadLine();

            Console.Write("Enter Risk Level (1-10): ");
            string risk = Console.ReadLine();

            if (int.TryParse(risk, out int riskVal) && riskVal >= 1 && riskVal <= 10)
            {
                securityLogs[logCount, 0] = "LOG-" + (logCount + 1).ToString("D3");
                securityLogs[logCount, 1] = ip;
                securityLogs[logCount, 2] = risk;

                logCount++;
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("Log successfully added to database.");
                Console.ResetColor();
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("Error: Risk level must be a number between 1 and 10.");
                Console.ResetColor();
            }
        }

        static void ViewSortedLogs()
        {
            if (logCount == 0)
            {
                Console.WriteLine("No logs to analyze.");
                return;
            }

            for (int i = 0; i < logCount - 1; i++)
            {
                for (int j = 0; j < logCount - i - 1; j++)
                {
                    int currentRisk = int.Parse(securityLogs[j, 2]);
                    int nextRisk = int.Parse(securityLogs[j + 1, 2]);

                    if (currentRisk < nextRisk)
                    {
                        for (int k = 0; k < 3; k++)
                        {
                            string temp = securityLogs[j, k];
                            securityLogs[j, k] = securityLogs[j + 1, k];
                            securityLogs[j + 1, k] = temp;
                        }
                    }
                }
            }

            Console.WriteLine("\n--- SECURITY REPORT (SORTED BY RISK) ---");
            Console.WriteLine("ID\t\tIP Address\tRisk\tStatus");
            Console.WriteLine("------------------------------------------------");

            for (int i = 0; i < logCount; i++)
            {
                int score = int.Parse(securityLogs[i, 2]);
                string status = GetThreatStatus(score); 

                Console.WriteLine($"{securityLogs[i, 0]}\t{securityLogs[i, 1]}\t{score}\t{status}");
            }
        }

        static void CheckBlacklist()
        {
            Console.Write("\nEnter IP to check: ");
            string searchIP = Console.ReadLine();

            bool isFound = IsIPBlacklisted(searchIP);

            if (isFound)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"ALERT: IP {searchIP} is in the BLACKLIST!");
                Console.ResetColor();
            }
            else
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine($"Clean: IP {searchIP} is not blacklisted.");
                Console.ResetColor();
            }
        }

        static string GetThreatStatus(int severity)
        {
            if (severity >= 8) return "[CRITICAL]";
            if (severity >= 5) return "[WARNING]";
            return "[SAFE]";
        }

        static bool IsIPBlacklisted(string inputIP)
        {
            foreach (string ip in blacklistedIPs)
            {
                if (ip == inputIP) return true;
            }
            return false;
        }
    }
}