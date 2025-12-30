import re
import math
import numpy as np
from urllib.parse import urlsplit

# List of all feature names (same as before)
fields_names = ['IsExecutable', 'IsPortEighty', 'ISIpAddressInDomainName', 'IsEmptyArgument',
                'CharacterContinuityRate', 'Spchar_URL', 'Tld',
                'Entropy_Domain', 'Entropy_Extension',
                'Len_URL', "Len_Domain", 'Len_Path', 'Len_Directory',
                'Len_Filename', 'Len_Extension',  'Len_Query', 'Len_Arg',
                'TokenCount_Domain', 'TokenCount_Path',
                'AvrgTokenLen_Domain', 'LongestTokenLen_Domain', 'AvrgTokenLen_Path',
                'Ldl_URL', 'Ldl_Domain', 'Ldl_Directory', 'Ldl_Filename', 'Ldl_Arg',
                'Dld_URL', 'Dld_Domain', 'Dld_Directory', 'Dld_Filename', 'Dld_Arg',
                'Ratio_PathURL', 'Ratio_ArgURL', 'Ratio_ArgDomain',
                'Ratio_DomainURL', 'Ratio_DomainPath', 'Ratio_ArgDirectory',
                'DotsCount_URL',
                'DigitCount_URL', 'DigitCount_Domain', 'DigitCount_Directory',
                'DigitCount_Filename', 'DigitCount_Extension', 'DigitCount_Query',
                'LetterCount_URL', 'LetterCount_Domain', 'LetterCount_Directory',
                'LetterCount_Filename', 'LetterCount_Extension', 'LetterCount_Query',
                'LongestTokenLen_Path', 'LongestVariableValue',
                'LongestWordLength_Domain', 'LongestWordLen_Path',
                'LongestWordLen_Filename', 'LongestWordLen_Arg',
                'Delimeter_URL', 'Delimeter_Domain', 'Delimeter_Path',
                'NumberRate_URL', 'NumberRate_Domain', 'NumberRate_Directory',
                'NumberRate_Filename', 'NumberRate_Extension', 'NumberRate_Query',
                'SymbolCount_URL', 'SymbolCount_Domain', 'SymbolCount_Directory',
                'SymbolCount_Filename', 'SymbolCount_Extension', 'SymbolCount_Query',
                'URL_Type_obf_Type']


def _get_entropy(string):
    if not string:
        return 0
    prob = [float(string.count(char)) / len(string) for char in dict.fromkeys(list(string))]
    return -sum([p * math.log(p) / math.log(2.0) for p in prob])


class URL:
    def __init__(self, url):
        self.features = dict.fromkeys(fields_names, 0)
        self.url_str = url
        if len(url.split("//")) == 1:
            url = "http://" + url
        self.url = urlsplit(url)
        self.url_length = len(url)
        temp = self.url.path.split("/")
        self.filename = ''
        self.extension = ''
        if temp[-1]:
            splt = temp[-1].split('.')
            if len(splt) > 1 and re.search(r'^[a-zA-Z0-9\s]*$', splt[-1]):
                self.extension = splt[-1]
                splt = splt[:-1]
            self.filename = '.'.join(splt)
            temp = temp[:-1]
        self.directory = ''.join(temp)
        self.query = {}
        self.features["IsEmptyArgument"] = 0
        if self.url.query:
            arguments = self.url.query.split("&")
            for arg in arguments:
                try:
                    indx, value = arg.split("=")
                    if not value:
                        self.features["IsEmptyArgument"] = 1
                    else:
                        self.query[indx] = value
                except ValueError:
                    self.features["IsEmptyArgument"] = 1


    def create_all_features(self):
        # === Basic features ===
        self.features["Tld"] = len(self.url.hostname.split(".")) if self.url.hostname else 0
        self.features["IsPortEighty"] = int(self.url.port == 8080)
        self.features["DotsCount_URL"] = self.url_str.count('.')
        self.features["ISIpAddressInDomainName"] = int(bool(re.findall(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", self.url.hostname)))

        # CharacterContinuityRate
        try:
            letter_max_count = max([len(i) for i in re.findall(r'[A-Za-z]+', self.url.hostname)])
        except:
            letter_max_count = 0
        try:
            digit_max_count = max([len(i) for i in re.findall(r'\d+', self.url.hostname)])
        except:
            digit_max_count = 0
        try:
            symbol_max_count = max([len(i) for i in re.findall(r'[\[.:/?=;\\,()\]+&]+', self.url.hostname)])
        except:
            symbol_max_count = 0
        self.features["CharacterContinuityRate"] = (letter_max_count + digit_max_count + symbol_max_count)/max(len(self.url.hostname), 1)
        self.features["LongestWordLength_Domain"] = letter_max_count

        self.features["IsExecutable"] = int(self.extension == "exe")

        # Token features
        self.features["TokenCount_Domain"] = len(re.findall(r'\w+', self.url.hostname))
        domain_tokens = re.findall(r'\w+', self.url.hostname)
        self.features["AvrgTokenLen_Domain"] = np.mean([len(i) for i in domain_tokens]) if domain_tokens else 0
        self.features["LongestTokenLen_Domain"] = max([len(i) for i in domain_tokens]) if domain_tokens else 0

        path_tokens = re.findall(r'\w+', self.url.path) if self.url.path else []
        self.features["TokenCount_Path"] = len(path_tokens)
        self.features["AvrgTokenLen_Path"] = np.mean([len(i) for i in path_tokens]) if path_tokens else 0
        self.features["LongestTokenLen_Path"] = max([len(i) for i in path_tokens]) if path_tokens else 0

        # Symbol features
        symbols = ['.', ':', '/', '?', '=', ',', ';', '(', ')', '[', ']', '+', "&"]
        def symbol_count(s):
            return sum(s.count(x) for x in symbols)
        self.features["SymbolCount_URL"] = symbol_count(self.url_str)
        self.features["SymbolCount_Domain"] = symbol_count(self.url.hostname)
        self.features["SymbolCount_Directory"] = symbol_count(self.directory)
        self.features["SymbolCount_Filename"] = symbol_count(self.filename)
        self.features["SymbolCount_Extension"] = symbol_count(self.extension)
        self.features["SymbolCount_Query"] = symbol_count(''.join(self.query.values()))
        self.features["Spchar_URL"] = self.url_str.count("/")

        # Count features
        self.features["DigitCount_URL"] = sum(c.isdigit() for c in self.url_str)
        self.features["DigitCount_Domain"] = sum(c.isdigit() for c in self.url.hostname)
        self.features["LetterCount_URL"] = sum(c.isalpha() for c in self.url_str)
        self.features["LetterCount_Domain"] = sum(c.isalpha() for c in self.url.hostname)

        # Length features
        self.features["Len_URL"] = self.url_length
        self.features["Len_Domain"] = len(self.url.hostname)
        self.features["Len_Path"] = len(self.url.path)
        self.features["Len_Directory"] = len(self.directory)
        self.features["Len_Filename"] = len(self.filename)
        self.features["Len_Extension"] = len(self.extension)
        self.features["Len_Arg"] = len(self.query)
        self.features["Len_Query"] = sum(len(v) for v in self.query.values())

        # Ratios
        self.features["Ratio_PathURL"] = self.features["Len_Path"]/max(self.features["Len_URL"],1)
        self.features["Ratio_ArgURL"] = self.features["Len_Arg"]/max(self.features["Len_URL"],1)
        self.features["Ratio_ArgDomain"] = self.features["Len_Arg"]/max(self.features["Len_Domain"],1)
        self.features["Ratio_DomainURL"] = self.features["Len_Domain"]/max(self.features["Len_URL"],1)
        self.features["Ratio_DomainPath"] = self.features["Len_Path"]/max(self.features["Len_Domain"],1)
        self.features["Ratio_ArgDirectory"] = self.features["Len_Arg"]/max(self.features["Len_Path"],1)

        # Entropy
        self.features["Entropy_Domain"] = _get_entropy(self.url.hostname)
        self.features["Entropy_Extension"] = _get_entropy(self.extension)

        # LDL/DLD features
        self.features["Ldl_URL"] = len(re.findall(r'[A-Za-z][0-9][A-Za-z]', self.url_str))
        self.features["Ldl_Domain"] = len(re.findall(r'[A-Za-z][0-9][A-Za-z]', self.url.hostname))
        self.features["Dld_URL"] = len(re.findall(r'[0-9][A-Za-z][0-9]', self.url_str))
        self.features["Dld_Domain"] = len(re.findall(r'[0-9][A-Za-z][0-9]', self.url.hostname))

        # Remaining URL type (set to 0 for server)
        self.features["URL_Type_obf_Type"] = 0

        # Fill any None with 0
        for k,v in self.features.items():
            if v is None or (isinstance(v,float) and np.isnan(v)):
                self.features[k] = 0


def extract_features(url):
    """Standalone function for server.py"""
    url_obj = URL(url)
    url_obj.create_all_features()
    return url_obj.features
