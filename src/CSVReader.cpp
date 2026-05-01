#include "../include/CSVReader.hpp"

std::vector<std::string> splitCSV(const std::string& line)
{
    std::vector<std::string> tokens;
    std::string token;
    bool in_quotes = false;

    for (char c : line) {
        if (c == '"') {
            in_quotes = !in_quotes;
        }
        else if (c == ',' && !in_quotes) {
            tokens.push_back(token);
            token.clear();
        }
        else {
            token += c;
        }
    }

    tokens.push_back(token);
    return tokens;
}