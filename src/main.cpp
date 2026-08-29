#include <gtirb/gtirb.hpp>

#include <boost/uuid/uuid_io.hpp>

#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <queue>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr std::size_t DefaultChunkBytes = 256ULL * 1024ULL * 1024ULL;

struct Range {
  uint64_t Low;
  uint64_t High;
};

struct Options {
  fs::path Generated;
  fs::path Reference;
  std::optional<Range> Selected;
  fs::path TempDir;
  std::optional<fs::path> TextReport;
  std::size_t ChunkBytes = DefaultChunkBytes;
  std::size_t MaxConsole = 12;
  std::optional<uint8_t> SampleCategory;
  std::optional<std::string> SampleBucket;
  bool KeepTemp = false;
  bool NoReport = false;
  bool IgnoreNames = false;
};

struct Record {
  uint8_t Category = 0;
  std::string Key;
  std::string Value;
};

bool operator<(const Record& A, const Record& B) {
  return std::tie(A.Category, A.Key, A.Value) <
         std::tie(B.Category, B.Key, B.Value);
}

bool sameKey(const Record& A, const Record& B) {
  return A.Category == B.Category && A.Key == B.Key;
}

uint64_t parseInteger(const std::string& Text) {
  std::size_t Used = 0;
  uint64_t Result = std::stoull(Text, &Used, 0);
  if (Used != Text.size())
    throw std::runtime_error("invalid integer: " + Text);
  return Result;
}

std::optional<Range> parseRange(const std::string& Text) {
  const auto Dash = Text.find('-');
  if (Dash == std::string::npos) {
    const uint64_t Address = parseInteger(Text);
    return Range{Address, Address + 1};
  }
  const uint64_t Low = parseInteger(Text.substr(0, Dash));
  const uint64_t High = parseInteger(Text.substr(Dash + 1));
  if (High < Low)
    throw std::runtime_error("invalid range: " + Text);
  return Range{Low, High};
}

bool inRange(const std::optional<uint64_t>& Address,
             const std::optional<Range>& Selected) {
  if (!Selected)
    return true;
  return Address && *Address >= Selected->Low && *Address < Selected->High;
}

std::string hexAddress(uint64_t Value) {
  std::ostringstream Out;
  Out << "0x" << std::hex << std::nouppercase << Value;
  return Out.str();
}

std::string jsonEscape(std::string_view Text) {
  std::ostringstream Out;
  Out << '"';
  for (unsigned char Ch : Text) {
    switch (Ch) {
    case '"': Out << "\\\""; break;
    case '\\': Out << "\\\\"; break;
    case '\b': Out << "\\b"; break;
    case '\f': Out << "\\f"; break;
    case '\n': Out << "\\n"; break;
    case '\r': Out << "\\r"; break;
    case '\t': Out << "\\t"; break;
    default:
      if (Ch < 0x20) {
        Out << "\\u" << std::hex << std::setw(4) << std::setfill('0')
            << static_cast<unsigned>(Ch) << std::dec;
      } else {
        Out << static_cast<char>(Ch);
      }
    }
  }
  Out << '"';
  return Out.str();
}

std::string jsonOptional(const std::optional<uint64_t>& Value) {
  return Value ? std::to_string(*Value) : "null";
}

std::string jsonOptionalSigned(const std::optional<int64_t>& Value) {
  return Value ? std::to_string(*Value) : "null";
}

class Sha1 {
public:
  Sha1() { reset(); }

  void update(const uint8_t* Data, std::size_t Size) {
    TotalBytes += Size;
    while (Size != 0) {
      const std::size_t Take = std::min(Size, Buffer.size() - Buffered);
      std::copy_n(Data, Take, Buffer.data() + Buffered);
      Buffered += Take;
      Data += Take;
      Size -= Take;
      if (Buffered == Buffer.size()) {
        transform(Buffer.data());
        Buffered = 0;
      }
    }
  }

  std::string finishHex() {
    const uint64_t Bits = TotalBytes * 8;
    const uint8_t Marker = 0x80;
    updatePadding(&Marker, 1);
    const uint8_t Zero = 0;
    while (Buffered != 56)
      updatePadding(&Zero, 1);
    std::array<uint8_t, 8> Length{};
    for (unsigned I = 0; I != 8; ++I)
      Length[7 - I] = static_cast<uint8_t>(Bits >> (I * 8));
    updatePadding(Length.data(), Length.size());

    std::ostringstream Out;
    Out << std::hex << std::setfill('0');
    for (uint32_t Word : State)
      Out << std::setw(8) << Word;
    return Out.str();
  }

private:
  static uint32_t rotateLeft(uint32_t X, unsigned N) {
    return (X << N) | (X >> (32 - N));
  }

  void reset() {
    State = {0x67452301U, 0xefcdab89U, 0x98badcfeU, 0x10325476U,
             0xc3d2e1f0U};
    Buffered = 0;
    TotalBytes = 0;
  }

  void updatePadding(const uint8_t* Data, std::size_t Size) {
    while (Size != 0) {
      const std::size_t Take = std::min(Size, Buffer.size() - Buffered);
      std::copy_n(Data, Take, Buffer.data() + Buffered);
      Buffered += Take;
      Data += Take;
      Size -= Take;
      if (Buffered == Buffer.size()) {
        transform(Buffer.data());
        Buffered = 0;
      }
    }
  }

  void transform(const uint8_t* Block) {
    uint32_t W[80]{};
    for (unsigned I = 0; I != 16; ++I) {
      W[I] = (static_cast<uint32_t>(Block[I * 4]) << 24) |
             (static_cast<uint32_t>(Block[I * 4 + 1]) << 16) |
             (static_cast<uint32_t>(Block[I * 4 + 2]) << 8) |
             static_cast<uint32_t>(Block[I * 4 + 3]);
    }
    for (unsigned I = 16; I != 80; ++I)
      W[I] = rotateLeft(W[I - 3] ^ W[I - 8] ^ W[I - 14] ^ W[I - 16], 1);

    uint32_t A = State[0], B = State[1], C = State[2], D = State[3], E = State[4];
    for (unsigned I = 0; I != 80; ++I) {
      uint32_t F = 0, K = 0;
      if (I < 20) {
        F = (B & C) | ((~B) & D); K = 0x5a827999U;
      } else if (I < 40) {
        F = B ^ C ^ D; K = 0x6ed9eba1U;
      } else if (I < 60) {
        F = (B & C) | (B & D) | (C & D); K = 0x8f1bbcdcU;
      } else {
        F = B ^ C ^ D; K = 0xca62c1d6U;
      }
      const uint32_t Temp = rotateLeft(A, 5) + F + E + K + W[I];
      E = D; D = C; C = rotateLeft(B, 30); B = A; A = Temp;
    }
    State[0] += A; State[1] += B; State[2] += C; State[3] += D; State[4] += E;
  }

  std::array<uint32_t, 5> State{};
  std::array<uint8_t, 64> Buffer{};
  std::size_t Buffered = 0;
  uint64_t TotalBytes = 0;
};

std::string sha1(const uint8_t* Data, std::size_t Size) {
  Sha1 Hash;
  if (Size != 0)
    Hash.update(Data, Size);
  return Hash.finishHex();
}

void writeU32(std::ostream& Out, uint32_t Value) {
  Out.write(reinterpret_cast<const char*>(&Value), sizeof(Value));
}

bool readU32(std::istream& In, uint32_t& Value) {
  return static_cast<bool>(In.read(reinterpret_cast<char*>(&Value), sizeof(Value)));
}

void writeRecord(std::ostream& Out, const Record& Item) {
  if (Item.Key.size() > std::numeric_limits<uint32_t>::max() ||
      Item.Value.size() > std::numeric_limits<uint32_t>::max())
    throw std::runtime_error("record too large");
  Out.put(static_cast<char>(Item.Category));
  writeU32(Out, static_cast<uint32_t>(Item.Key.size()));
  writeU32(Out, static_cast<uint32_t>(Item.Value.size()));
  Out.write(Item.Key.data(), static_cast<std::streamsize>(Item.Key.size()));
  Out.write(Item.Value.data(), static_cast<std::streamsize>(Item.Value.size()));
  if (!Out)
    throw std::runtime_error("failed writing temporary chunk");
}

bool readRecord(std::istream& In, Record& Item) {
  const int Category = In.get();
  if (Category == EOF)
    return false;
  uint32_t KeySize = 0, ValueSize = 0;
  if (!readU32(In, KeySize) || !readU32(In, ValueSize))
    throw std::runtime_error("truncated temporary chunk header");
  Item.Category = static_cast<uint8_t>(Category);
  Item.Key.resize(KeySize);
  Item.Value.resize(ValueSize);
  if (!In.read(Item.Key.data(), KeySize) || !In.read(Item.Value.data(), ValueSize))
    throw std::runtime_error("truncated temporary chunk record");
  return true;
}

class ChunkWriter {
public:
  ChunkWriter(fs::path Directory, std::string Prefix, std::size_t Budget)
      : Dir(std::move(Directory)), Name(std::move(Prefix)), Limit(Budget) {}

  void add(Record Item) {
    Bytes += sizeof(Record) + Item.Key.capacity() + Item.Value.capacity();
    Buffer.push_back(std::move(Item));
    if (Bytes >= Limit)
      flush();
  }

  void flush() {
    if (Buffer.empty())
      return;
    std::sort(Buffer.begin(), Buffer.end());
    const fs::path Path = Dir / (Name + "." + std::to_string(Paths.size()) + ".bin");
    std::ofstream Out(Path, std::ios::binary | std::ios::trunc);
    if (!Out)
      throw std::runtime_error("cannot create temporary chunk: " + Path.string());
    for (const Record& Item : Buffer)
      writeRecord(Out, Item);
    Out.close();
    if (!Out)
      throw std::runtime_error("failed closing temporary chunk: " + Path.string());
    Paths.push_back(Path);
    std::vector<Record>().swap(Buffer);
    Bytes = 0;
  }

  const std::vector<fs::path>& paths() const { return Paths; }

private:
  fs::path Dir;
  std::string Name;
  std::size_t Limit;
  std::size_t Bytes = 0;
  std::vector<Record> Buffer;
  std::vector<fs::path> Paths;
};

class ChunkMerger {
  struct Source {
    std::ifstream Input;
    Record Current;
  };
  struct HeapItem {
    Record Item;
    std::size_t SourceIndex;
  };
  struct Greater {
    bool operator()(const HeapItem& A, const HeapItem& B) const {
      return B.Item < A.Item;
    }
  };

public:
  explicit ChunkMerger(const std::vector<fs::path>& Paths) {
    Sources.reserve(Paths.size());
    for (const fs::path& Path : Paths) {
      Sources.emplace_back();
      Source& S = Sources.back();
      S.Input.open(Path, std::ios::binary);
      if (!S.Input)
        throw std::runtime_error("cannot open temporary chunk: " + Path.string());
      if (readRecord(S.Input, S.Current))
        Heap.push(HeapItem{S.Current, Sources.size() - 1});
    }
  }

  bool next(Record& Out) {
    if (Heap.empty())
      return false;
    HeapItem Top = std::move(const_cast<HeapItem&>(Heap.top()));
    Heap.pop();
    Out = std::move(Top.Item);
    Source& S = Sources[Top.SourceIndex];
    if (readRecord(S.Input, S.Current))
      Heap.push(HeapItem{S.Current, Top.SourceIndex});
    return true;
  }

private:
  std::vector<Source> Sources;
  std::priority_queue<HeapItem, std::vector<HeapItem>, Greater> Heap;
};

void writeString(std::ostream& Out, const std::string& Value) {
  if (Value.size() > std::numeric_limits<uint32_t>::max())
    throw std::runtime_error("temporary key too large");
  writeU32(Out, static_cast<uint32_t>(Value.size()));
  Out.write(Value.data(), static_cast<std::streamsize>(Value.size()));
}

bool readString(std::istream& In, std::string& Value) {
  uint32_t Size = 0;
  if (!readU32(In, Size))
    return false;
  Value.resize(Size);
  if (!In.read(Value.data(), Size))
    throw std::runtime_error("truncated temporary key file");
  return true;
}

std::optional<uint64_t> addressOf(const gtirb::CodeBlock& Block) {
  if (auto Address = Block.getAddress())
    return static_cast<uint64_t>(*Address);
  return std::nullopt;
}

std::optional<uint64_t> addressOf(const gtirb::DataBlock& Block) {
  if (auto Address = Block.getAddress())
    return static_cast<uint64_t>(*Address);
  return std::nullopt;
}

std::optional<uint64_t> addressOf(const gtirb::ByteInterval& Interval,
                                  uint64_t Offset) {
  if (auto Address = Interval.getAddress())
    return static_cast<uint64_t>(*Address) + Offset;
  return std::nullopt;
}

std::optional<uint64_t> nameAddress(const std::string& Name) {
  std::string_view Digits;
  if (Name.rfind("$L_", 0) == 0)
    Digits = std::string_view(Name).substr(3);
  else if (Name.rfind("FUN_", 0) == 0)
    Digits = std::string_view(Name).substr(4);
  else
    return std::nullopt;
  if (Digits.empty() ||
      !std::all_of(Digits.begin(), Digits.end(), [](unsigned char Ch) {
        return std::isxdigit(Ch) != 0;
      }))
    return std::nullopt;
  uint64_t Value = 0;
  for (char Ch : Digits) {
    Value <<= 4;
    if (Ch >= '0' && Ch <= '9') Value += Ch - '0';
    else if (Ch >= 'a' && Ch <= 'f') Value += Ch - 'a' + 10;
    else Value += Ch - 'A' + 10;
  }
  return Value;
}

std::optional<uint64_t> hexSuffix(std::string_view Name,
                                  std::string_view Prefix) {
  if (Name.rfind(Prefix, 0) != 0)
    return std::nullopt;
  const std::string_view Digits = Name.substr(Prefix.size());
  if (Digits.empty() ||
      !std::all_of(Digits.begin(), Digits.end(), [](unsigned char Ch) {
        return std::isxdigit(Ch) != 0;
      }))
    return std::nullopt;
  uint64_t Value = 0;
  for (char Ch : Digits) {
    Value <<= 4;
    if (Ch >= '0' && Ch <= '9') Value += Ch - '0';
    else if (Ch >= 'a' && Ch <= 'f') Value += Ch - 'a' + 10;
    else Value += Ch - 'A' + 10;
  }
  return Value;
}

std::optional<uint64_t>
semanticSymbolAddress(const gtirb::Symbol* Symbol, uint64_t ImageBase) {
  if (!Symbol)
    return std::nullopt;
  const std::string& Name = Symbol->getName();
  if (Name == "__ImageBase")
    return ImageBase;
  if (auto Rva = hexSuffix(Name, "PD_"))
    return ImageBase + *Rva;
  for (std::string_view Prefix : {"FUN_", ".L_", "$L_", "loc_", "sub_"}) {
    if (auto Address = hexSuffix(Name, Prefix))
      return Address;
  }
  if (auto Address = Symbol->getAddress())
    return static_cast<uint64_t>(*Address);
  return std::nullopt;
}

std::string semanticSymbolKind(const gtirb::Symbol* Symbol) {
  if (!Symbol)
    return "none";
  if (Symbol->getReferent<gtirb::CodeBlock>())
    return "code";
  if (Symbol->getReferent<gtirb::DataBlock>())
    return "data";
  if (Symbol->getReferent<gtirb::ProxyBlock>())
    return "proxy";
  if (Symbol->getAddress())
    return "value";
  return "none";
}

std::optional<int64_t> checkedAdd(int64_t Left, int64_t Right) {
  if ((Right > 0 && Left > std::numeric_limits<int64_t>::max() - Right) ||
      (Right < 0 && Left < std::numeric_limits<int64_t>::min() - Right))
    return std::nullopt;
  return Left + Right;
}

std::string decodeModeName(gtirb::DecodeMode Mode) {
  switch (Mode) {
  case gtirb::DecodeMode::Default: return "Default";
  case gtirb::DecodeMode::Thumb: return "Thumb";
  case gtirb::DecodeMode::Compressed: return "Compressed";
  }
  return std::to_string(static_cast<unsigned>(Mode));
}

std::string bytesHex(const uint8_t* Data, std::size_t Size) {
  std::ostringstream Out;
  Out << std::hex << std::setfill('0');
  for (std::size_t I = 0; I != Size; ++I) {
    if (I != 0) Out << ' ';
    Out << std::setw(2) << static_cast<unsigned>(Data[I]);
  }
  return Out.str();
}

std::string symbolName(const gtirb::Symbol* Symbol) {
  return Symbol ? Symbol->getName() : "None";
}

std::string attributeName(gtirb::SymAttribute Attribute) {
#define ATTRIBUTE_CASE(Name) case gtirb::SymAttribute::Name: return #Name
  switch (Attribute) {
  ATTRIBUTE_CASE(GOT);
  ATTRIBUTE_CASE(GOTPC);
  ATTRIBUTE_CASE(GOTOFF);
  ATTRIBUTE_CASE(GOTREL);
  ATTRIBUTE_CASE(PLT);
  ATTRIBUTE_CASE(PLTOFF);
  ATTRIBUTE_CASE(PCREL);
  ATTRIBUTE_CASE(SECREL);
  ATTRIBUTE_CASE(TLS);
  ATTRIBUTE_CASE(TLSGD);
  ATTRIBUTE_CASE(TLSLD);
  ATTRIBUTE_CASE(TLSLDM);
  ATTRIBUTE_CASE(TLSCALL);
  ATTRIBUTE_CASE(TLSDESC);
  ATTRIBUTE_CASE(TPREL);
  ATTRIBUTE_CASE(TPOFF);
  ATTRIBUTE_CASE(DTPREL);
  ATTRIBUTE_CASE(DTPOFF);
  ATTRIBUTE_CASE(DTPMOD);
  ATTRIBUTE_CASE(NTPOFF);
  ATTRIBUTE_CASE(PAGE);
  ATTRIBUTE_CASE(PAGEOFF);
  ATTRIBUTE_CASE(CALL);
  ATTRIBUTE_CASE(LO);
  ATTRIBUTE_CASE(HI);
  ATTRIBUTE_CASE(HIGHER);
  ATTRIBUTE_CASE(HIGHEST);
  ATTRIBUTE_CASE(GOTNTPOFF);
  ATTRIBUTE_CASE(INDNTPOFF);
  ATTRIBUTE_CASE(G0);
  ATTRIBUTE_CASE(G1);
  ATTRIBUTE_CASE(G2);
  ATTRIBUTE_CASE(G3);
  ATTRIBUTE_CASE(UPPER16);
  ATTRIBUTE_CASE(LOWER16);
  ATTRIBUTE_CASE(LO12);
  ATTRIBUTE_CASE(LO15);
  ATTRIBUTE_CASE(LO14);
  ATTRIBUTE_CASE(HI12);
  ATTRIBUTE_CASE(HI21);
  ATTRIBUTE_CASE(S);
  ATTRIBUTE_CASE(PG);
  ATTRIBUTE_CASE(NC);
  ATTRIBUTE_CASE(ABS);
  ATTRIBUTE_CASE(PREL);
  ATTRIBUTE_CASE(PREL31);
  ATTRIBUTE_CASE(TARGET1);
  ATTRIBUTE_CASE(TARGET2);
  ATTRIBUTE_CASE(SBREL);
  ATTRIBUTE_CASE(TLSLDO);
  ATTRIBUTE_CASE(HI16);
  ATTRIBUTE_CASE(LO16);
  ATTRIBUTE_CASE(GPREL);
  ATTRIBUTE_CASE(DISP);
  ATTRIBUTE_CASE(OFST);
  ATTRIBUTE_CASE(H);
  ATTRIBUTE_CASE(L);
  ATTRIBUTE_CASE(HA);
  ATTRIBUTE_CASE(HIGH);
  ATTRIBUTE_CASE(HIGHA);
  ATTRIBUTE_CASE(HIGHERA);
  ATTRIBUTE_CASE(HIGHESTA);
  ATTRIBUTE_CASE(TOCBASE);
  ATTRIBUTE_CASE(TOC);
  ATTRIBUTE_CASE(NOTOC);
  }
#undef ATTRIBUTE_CASE
  return std::to_string(static_cast<unsigned>(Attribute));
}

std::string attributesText(const gtirb::SymAttributeSet& Attributes) {
  std::vector<std::string> Names;
  Names.reserve(Attributes.size());
  for (gtirb::SymAttribute Attribute : Attributes)
    Names.push_back("Attribute." + attributeName(Attribute));
  std::sort(Names.begin(), Names.end());
  std::ostringstream Out;
  Out << '[';
  for (std::size_t I = 0; I != Names.size(); ++I) {
    if (I != 0) Out << ", ";
    Out << '\'' << Names[I] << '\'';
  }
  Out << ']';
  return Out.str();
}

std::pair<std::string, std::string>
symbolicExpressionText(const gtirb::SymbolicExpression& Expression,
                       bool IgnoreNames, uint64_t ImageBase) {
  if (const auto* Item = std::get_if<gtirb::SymAddrConst>(&Expression)) {
    std::ostringstream Out;
    if (IgnoreNames) {
      const auto Address = semanticSymbolAddress(Item->Sym, ImageBase);
      const auto Value = Address && *Address <=
                                      static_cast<uint64_t>(
                                          std::numeric_limits<int64_t>::max())
                             ? checkedAdd(static_cast<int64_t>(*Address),
                                          Item->Offset)
                             : std::nullopt;
      if (Value) {
        Out << "SymAddrConst(value=" << *Value;
      } else {
        Out << "SymAddrConst(offset=" << Item->Offset
            << ",symbol_kind=" << semanticSymbolKind(Item->Sym);
      }
      Out << ",attrs=" << attributesText(Item->Attributes) << ')';
    } else {
      Out << "SymAddrConst(offset=" << Item->Offset
          << ",symbol=" << symbolName(Item->Sym)
          << ",attrs=" << attributesText(Item->Attributes) << ')';
    }
    return {"SymAddrConst", Out.str()};
  }
  const auto& Item = std::get<gtirb::SymAddrAddr>(Expression);
  std::ostringstream Out;
  if (IgnoreNames) {
    const auto Address1 = semanticSymbolAddress(Item.Sym1, ImageBase);
    const auto Address2 = semanticSymbolAddress(Item.Sym2, ImageBase);
    std::optional<int64_t> Value;
    if (Address1 && Address2 &&
        *Address1 <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) &&
        *Address2 <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) &&
        Item.Scale != 0) {
      const int64_t Delta = static_cast<int64_t>(*Address1) -
                            static_cast<int64_t>(*Address2);
      // Delta cannot be INT64_MIN when both inputs are non-negative int64_t.
      Value = checkedAdd(Delta / Item.Scale, Item.Offset);
    }
    if (Value) {
      Out << "SymAddrAddr(value=" << *Value;
    } else {
      Out << "SymAddrAddr(scale=" << Item.Scale << ",offset=" << Item.Offset
          << ",symbol1_kind=" << semanticSymbolKind(Item.Sym1)
          << ",symbol2_kind=" << semanticSymbolKind(Item.Sym2);
    }
    Out << ",attrs=" << attributesText(Item.Attributes) << ')';
  } else {
    Out << "SymAddrAddr(scale=" << Item.Scale << ",offset=" << Item.Offset
        << ",symbol1=" << symbolName(Item.Sym1)
        << ",symbol2=" << symbolName(Item.Sym2)
        << ",attrs=" << attributesText(Item.Attributes) << ')';
  }
  return {"SymAddrAddr", Out.str()};
}

std::string memoryUsage() {
#ifdef _WIN32
  PROCESS_MEMORY_COUNTERS_EX Counters{};
  Counters.cb = sizeof(Counters);
  if (GetProcessMemoryInfo(GetCurrentProcess(),
                           reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&Counters),
                           sizeof(Counters))) {
    std::ostringstream Out;
    Out << std::fixed << std::setprecision(2)
        << static_cast<double>(Counters.PrivateUsage) / (1024.0 * 1024.0 * 1024.0)
        << " GiB private, "
        << static_cast<double>(Counters.WorkingSetSize) / (1024.0 * 1024.0 * 1024.0)
        << " GiB working set";
    return Out.str();
  }
#endif
  return "memory unavailable";
}

struct Counts {
  uint64_t Symbols = 0;
  uint64_t Blocks = 0;
  uint64_t SymExprs = 0;
  uint64_t Coalesced = 0;
};

void buildCoalesced(ChunkWriter& Main, ChunkWriter& Candidates,
                    const fs::path& TempRoot, const std::string& Side,
                    Counts& Result) {
  Candidates.flush();
  const fs::path QualifiedPath = TempRoot / (Side + ".qualified.bin");
  {
    ChunkMerger Merge(Candidates.paths());
    std::ofstream Qualified(QualifiedPath, std::ios::binary | std::ios::trunc);
    if (!Qualified)
      throw std::runtime_error("cannot create coalesced key file");
    Record Item;
    bool Have = Merge.next(Item);
    while (Have) {
      const std::string GroupKey = Item.Key;
      uint64_t Count = 0;
      std::string PreviousNameVa;
      uint64_t DistinctNameVas = 0;
      do {
        const auto Separator = Item.Value.find('\0');
        if (Separator == std::string::npos)
          throw std::runtime_error("corrupt internal coalesced candidate");
        const std::string CurrentNameVa = Item.Value.substr(0, Separator);
        if (Count == 0 || CurrentNameVa != PreviousNameVa) {
          ++DistinctNameVas;
          PreviousNameVa = CurrentNameVa;
        }
        ++Count;
        Have = Merge.next(Item);
      } while (Have && Item.Key == GroupKey);
      if (Count > 1 && DistinctNameVas > 1) {
        writeString(Qualified, GroupKey);
        ++Result.Coalesced;
      }
    }
  }

  {
    ChunkMerger Merge(Candidates.paths());
    std::ifstream Qualified(QualifiedPath, std::ios::binary);
    std::string QualifiedKey;
    bool HaveQualified = readString(Qualified, QualifiedKey);
    Record Item;
    while (Merge.next(Item)) {
      while (HaveQualified && QualifiedKey < Item.Key)
        HaveQualified = readString(Qualified, QualifiedKey);
      if (HaveQualified && QualifiedKey == Item.Key) {
        const auto Separator = Item.Value.find('\0');
        Main.add(Record{3, Item.Key, Item.Value.substr(Separator + 1)});
      }
    }
  }
}

Counts collectFile(const fs::path& Path, const std::optional<Range>& Selected,
                   ChunkWriter& Main, ChunkWriter& Candidates,
                   const fs::path& TempRoot, const std::string& Side,
                   bool IgnoreNames) {
  std::cout << "gtirb-compare: loading " << Side << ": " << Path.string() << '\n';
  std::ifstream Input(Path, std::ios::binary);
  if (!Input)
    throw std::runtime_error("cannot open GTIRB: " + Path.string());

  Counts Result;
  {
    gtirb::Context Context;
    gtirb::IRLoadOptions LoadOptions;
    LoadOptions.LoadCFGEdges = false;
    auto MaybeIR = gtirb::IR::load(Context, Input, LoadOptions);
    if (!MaybeIR)
      throw std::runtime_error("failed loading GTIRB: " + MaybeIR.getError().message());
    gtirb::IR* IR = *MaybeIR;
    std::cout << "gtirb-compare: loaded " << Side << " (CFG edges skipped; "
              << memoryUsage() << ")\n";

    for (const gtirb::Module& Module : IR->modules()) {
      const std::string& ModuleName = Module.getName();
      const uint64_t ImageBase = static_cast<uint64_t>(Module.getPreferredAddr());

      for (const gtirb::Symbol& Symbol : Module.symbols()) {
        const std::string& Name = Symbol.getName();
        const auto NameVa = nameAddress(Name);
        const auto SemanticVa = semanticSymbolAddress(&Symbol, ImageBase);
        std::string ReferentKind;
        std::optional<uint64_t> ReferentVa;
        std::optional<uint64_t> ReferentSize;

        if (const auto* Block = Symbol.getReferent<gtirb::CodeBlock>()) {
          ReferentKind = "code";
          ReferentVa = addressOf(*Block);
          ReferentSize = Block->getSize();
        } else if (const auto* Block = Symbol.getReferent<gtirb::DataBlock>()) {
          ReferentKind = "data";
          ReferentVa = addressOf(*Block);
          ReferentSize = Block->getSize();
        } else if (Symbol.getReferent<gtirb::ProxyBlock>()) {
          ReferentKind = "proxy";
        }

        const auto& FilterVa = IgnoreNames ? SemanticVa : NameVa;
        if (!inRange(ReferentVa, Selected) && !inRange(FilterVa, Selected))
          continue;

        std::optional<uint64_t> Value;
        if (!Symbol.hasReferent()) {
          if (auto Address = Symbol.getAddress())
            Value = static_cast<uint64_t>(*Address);
        }
        std::optional<int64_t> NameDelta;
        if (NameVa && ReferentVa)
          NameDelta = static_cast<int64_t>(*ReferentVa - *NameVa);

        const std::string ReferentKindJson =
            ReferentKind.empty() ? "null" : jsonEscape(ReferentKind);
        std::string Json;
        std::string Key;
        if (IgnoreNames) {
          Json = "{\"module\":" + jsonEscape(ModuleName) +
                 ",\"target_va\":" + jsonOptional(SemanticVa) +
                 ",\"referent_kind\":" + ReferentKindJson +
                 ",\"referent_size\":" + jsonOptional(ReferentSize) +
                 ",\"referent_va\":" + jsonOptional(ReferentVa) + "}";
          // The semantic descriptor is also the key. Multiple aliases with the
          // same address, size, and referent type intentionally collapse.
          Key = ModuleName + ":" + Json;
        } else {
          Json = "{\"module\":" + jsonEscape(ModuleName) +
                 ",\"name\":" + jsonEscape(Name) +
                 ",\"name_delta\":" + jsonOptionalSigned(NameDelta) +
                 ",\"name_va\":" + jsonOptional(NameVa) +
                 ",\"referent_kind\":" + ReferentKindJson +
                 ",\"referent_size\":" + jsonOptional(ReferentSize) +
                 ",\"referent_va\":" + jsonOptional(ReferentVa) +
                 ",\"value\":" + jsonOptional(Value) + "}";
          Key = ModuleName + ":" + Name;
        }

        Main.add(Record{0, std::move(Key), Json});
        ++Result.Symbols;
        if (!IgnoreNames && NameVa && ReferentVa) {
          const std::string GroupKey = ModuleName + ":" + ReferentKind + ":" +
                                       hexAddress(*ReferentVa);
          std::ostringstream Prefix;
          Prefix << std::hex << std::setw(16) << std::setfill('0') << *NameVa;
          Candidates.add(Record{0, GroupKey, Prefix.str() + std::string(1, '\0') + Json});
        }
      }

      for (const gtirb::Section& Section : Module.sections()) {
        const std::string& SectionName = Section.getName();
        for (const gtirb::ByteInterval& Interval : Section.byte_intervals()) {
          const uint8_t* Contents = Interval.rawBytes<uint8_t>();
          const uint64_t InitializedSize = Interval.getInitializedSize();
          for (const gtirb::Node& Node : Interval.blocks()) {
            const auto* Code = gtirb::dyn_cast<gtirb::CodeBlock>(&Node);
            const auto* Data = gtirb::dyn_cast<gtirb::DataBlock>(&Node);
            if (!Code && !Data)
              continue;
            const uint64_t Offset = Code ? Code->getOffset() : Data->getOffset();
            const uint64_t Size = Code ? Code->getSize() : Data->getSize();
            const auto Va = addressOf(Interval, Offset);
            if (!inRange(Va, Selected))
              continue;
            const std::string Kind = Code ? "code" : "data";
            const uint64_t Available = Offset <= InitializedSize
                                           ? InitializedSize - Offset
                                           : 0;
            const std::size_t ByteCount = static_cast<std::size_t>(
                std::min<uint64_t>(Size, Available));
            const uint8_t* BlockBytes =
                ByteCount == 0 ? nullptr : Contents + Offset;
            const std::size_t PreviewSize = std::min<std::size_t>(24, ByteCount);
            const std::string DecodeMode =
                Code ? jsonEscape(decodeModeName(Code->getDecodeMode())) : "null";
            const std::string Json =
                "{\"bytes_hex\":" +
                jsonEscape(bytesHex(BlockBytes, PreviewSize)) +
                ",\"bytes_sha1\":" + jsonEscape(sha1(BlockBytes, ByteCount)) +
                ",\"decode_mode\":" + DecodeMode +
                ",\"kind\":" + jsonEscape(Kind) +
                ",\"module\":" + jsonEscape(ModuleName) +
                ",\"offset\":" + std::to_string(Offset) +
                ",\"section\":" + jsonEscape(SectionName) +
                ",\"size\":" + std::to_string(Size) +
                ",\"va\":" + jsonOptional(Va) + "}";
            std::string VaKey;
            if (Va) {
              VaKey = hexAddress(*Va);
            } else {
              std::ostringstream UUID;
              UUID << Node.getUUID();
              VaKey = "uuid:" + UUID.str();
            }
            Main.add(Record{1, ModuleName + ":" + SectionName + ":" + VaKey +
                                  ":" + Kind,
                            Json});
            ++Result.Blocks;
          }

          for (const auto& Element : Interval.symbolic_expressions()) {
            const uint64_t Offset = Element.getOffset();
            const auto Va = addressOf(Interval, Offset);
            if (!inRange(Va, Selected))
              continue;
            const auto [Kind, Text] =
                symbolicExpressionText(Element.getSymbolicExpression(),
                                       IgnoreNames, ImageBase);
            const std::string Json =
                "{\"kind\":" + jsonEscape(Kind) +
                ",\"module\":" + jsonEscape(ModuleName) +
                ",\"section\":" + jsonEscape(SectionName) +
                ",\"text\":" + jsonEscape(Text) +
                ",\"va\":" + jsonOptional(Va) + "}";
            const std::string VaKey = Va ? hexAddress(*Va)
                                         : "off:" + std::to_string(Offset);
            Main.add(Record{2, ModuleName + ":" + SectionName + ":" + VaKey,
                            Json});
            ++Result.SymExprs;
          }
        }
      }
    }

    std::cout << "gtirb-compare: collected " << Side << " before release ("
              << memoryUsage() << ")\n";
  }
  std::cout << "gtirb-compare: released " << Side << " IR (" << memoryUsage()
            << ")\n";

  if (!IgnoreNames)
    buildCoalesced(Main, Candidates, TempRoot, Side, Result);
  Main.flush();
  std::cout << "gtirb-compare: indexed " << Side
            << ": symbols=" << Result.Symbols
            << ", blocks=" << Result.Blocks
            << ", symexprs=" << Result.SymExprs
            << ", coalesced_labels=" << Result.Coalesced
            << ", chunks=" << Main.paths().size() << '\n';
  return Result;
}

struct CategoryResult {
  uint64_t Missing = 0;
  uint64_t Extra = 0;
  uint64_t Changed = 0;
};

struct Comparison {
  std::array<CategoryResult, 4> Categories{};
  std::map<std::pair<uint8_t, std::string>, std::size_t> SampleCounts;
  std::map<std::tuple<uint8_t, std::string, std::string>, uint64_t> ClassCounts;
  std::vector<std::string> Samples;
};

std::string recordClass(const Record& Item) {
  const std::string& Value = Item.Value;
  if (Item.Category == 0) {
    std::string Family = "other";
    if (Value.find(",\"name\":\"PD_") != std::string::npos)
      Family = "PD";
    else if (Value.find(",\"name\":\"FUN_") != std::string::npos)
      Family = "FUN";
    else if (Value.find(",\"name\":\".L_") != std::string::npos ||
             Value.find(",\"name\":\"$L_") != std::string::npos ||
             Value.find(",\"name\":\"loc_") != std::string::npos)
      Family = "local";
    else if (Value.find(",\"name\":\"sub_") != std::string::npos)
      Family = "sub";

    std::string Referent = "value";
    if (Value.find(",\"referent_kind\":\"code\"") != std::string::npos)
      Referent = "code";
    else if (Value.find(",\"referent_kind\":\"data\"") != std::string::npos)
      Referent = "data";
    else if (Value.find(",\"referent_kind\":\"proxy\"") != std::string::npos)
      Referent = "proxy";
    else if (Value.find(",\"referent_kind\":null") != std::string::npos)
      Referent = "none";

    std::string Size = "na";
    if (Value.find(",\"referent_size\":0,") != std::string::npos)
      Size = "zero";
    else if (Value.find(",\"referent_size\":null,") == std::string::npos)
      Size = "positive";
    return Family + ":" + Referent + ":" + Size;
  }
  if (Item.Category == 1) {
    const bool Code = Value.find(",\"kind\":\"code\"") != std::string::npos;
    const bool Zero = Value.find(",\"size\":0,") != std::string::npos;
    return std::string(Code ? "code" : "data") + ":" +
           (Zero ? "zero" : "positive");
  }
  if (Item.Category == 2) {
    const bool AddrAddr =
        Value.find("\"kind\":\"SymAddrAddr\"") != std::string::npos;
    const bool PcRel = Value.find("PCREL") != std::string::npos;
    return std::string(AddrAddr ? "SymAddrAddr" : "SymAddrConst") + ":" +
           (PcRel ? "PCREL" : "non-PCREL");
  }
  return "coalesced";
}

void addClass(Comparison& Result, const std::string& Bucket,
              const Record& Item) {
  ++Result.ClassCounts[{Item.Category, Bucket, recordClass(Item)}];
}

void addSample(Comparison& Result, std::size_t Limit,
               std::optional<uint8_t> CategoryFilter,
               const std::optional<std::string>& BucketFilter,
               const std::string& Bucket, const Record& Item) {
  if ((CategoryFilter && Item.Category != *CategoryFilter) ||
      (BucketFilter && Bucket != *BucketFilter))
    return;
  auto& Count = Result.SampleCounts[{Item.Category, Bucket}];
  if (Count >= Limit)
    return;
  ++Count;
  Result.Samples.push_back(Bucket + " " + Item.Key + " " + Item.Value);
}

void consumeGroup(ChunkMerger& Reader, Record& Current, bool& Have,
                  uint8_t Category, const std::string& Key) {
  do {
    Have = Reader.next(Current);
  } while (Have && Current.Category == Category && Current.Key == Key);
}

Comparison compareChunks(const std::vector<fs::path>& GeneratedPaths,
                         const std::vector<fs::path>& ReferencePaths,
                         std::size_t SampleLimit,
                         std::optional<uint8_t> SampleCategory,
                         const std::optional<std::string>& SampleBucket,
                         bool IgnoreNames) {
  ChunkMerger Generated(GeneratedPaths);
  ChunkMerger Reference(ReferencePaths);
  Record G, R;
  bool HaveG = Generated.next(G);
  bool HaveR = Reference.next(R);
  Comparison Result;

  while (HaveG || HaveR) {
    if (!HaveG || (HaveR && std::tie(R.Category, R.Key) <
                                std::tie(G.Category, G.Key))) {
      ++Result.Categories[R.Category].Missing;
      addClass(Result, "missing", R);
      addSample(Result, SampleLimit, SampleCategory, SampleBucket, "missing", R);
      const uint8_t Category = R.Category;
      const std::string Key = R.Key;
      consumeGroup(Reference, R, HaveR, Category, Key);
      continue;
    }
    if (!HaveR || std::tie(G.Category, G.Key) <
                      std::tie(R.Category, R.Key)) {
      ++Result.Categories[G.Category].Extra;
      addClass(Result, "extra", G);
      addSample(Result, SampleLimit, SampleCategory, SampleBucket, "extra", G);
      const uint8_t Category = G.Category;
      const std::string Key = G.Key;
      consumeGroup(Generated, G, HaveG, Category, Key);
      continue;
    }

    const uint8_t Category = G.Category;
    const std::string Key = G.Key;
    const Record FirstGenerated = G;
    const Record FirstReference = R;
    bool Equal = true;
    Record Sample = G;
    if (IgnoreNames && Category == 0) {
      // Symbol aliases form a set in this mode. Their spelling and multiplicity
      // carry no additional address/size/type information.
      consumeGroup(Generated, G, HaveG, Category, Key);
      consumeGroup(Reference, R, HaveR, Category, Key);
      continue;
    }
    while (HaveG && HaveR && G.Category == Category && R.Category == Category &&
           G.Key == Key && R.Key == Key) {
      if (G.Value == R.Value) {
        HaveG = Generated.next(G);
        HaveR = Reference.next(R);
      } else if (G.Value < R.Value) {
        Equal = false;
        HaveG = Generated.next(G);
      } else {
        Equal = false;
        HaveR = Reference.next(R);
      }
    }
    while (HaveG && G.Category == Category && G.Key == Key) {
      Equal = false;
      HaveG = Generated.next(G);
    }
    while (HaveR && R.Category == Category && R.Key == Key) {
      Equal = false;
      HaveR = Reference.next(R);
    }
    if (!Equal) {
      ++Result.Categories[Category].Changed;
      const std::string GeneratedClass = recordClass(FirstGenerated);
      const std::string ReferenceClass = recordClass(FirstReference);
      ++Result.ClassCounts[{Category, "changed",
                            GeneratedClass == ReferenceClass
                                ? GeneratedClass
                                : GeneratedClass + "->" + ReferenceClass}];
      addSample(Result, SampleLimit, SampleCategory, SampleBucket, "changed", Sample);
    }
  }
  return Result;
}

const std::array<const char*, 4> CategoryNames = {
    "symbols", "blocks", "symexprs", "coalesced_labels"};

uint64_t differenceCount(const Comparison& Result) {
  uint64_t Total = 0;
  for (const auto& Item : Result.Categories)
    Total += Item.Missing + Item.Extra + Item.Changed;
  return Total;
}

void printSummary(std::ostream& Out, const Comparison& Result) {
  for (std::size_t I = 0; I != CategoryNames.size(); ++I) {
    const auto& Item = Result.Categories[I];
    Out << CategoryNames[I] << ": missing=" << Item.Missing
        << " extra=" << Item.Extra << " changed=" << Item.Changed << '\n';
  }
  std::vector<std::pair<std::tuple<uint8_t, std::string, std::string>, uint64_t>>
      Classes(Result.ClassCounts.begin(), Result.ClassCounts.end());
  std::sort(Classes.begin(), Classes.end(), [](const auto& A, const auto& B) {
    return A.second != B.second ? A.second > B.second : A.first < B.first;
  });
  Out << "difference classes:\n";
  for (const auto& [Key, Count] : Classes) {
    const auto& [Category, Bucket, Class] = Key;
    Out << "  " << CategoryNames[Category] << ':' << Bucket << ':' << Class
        << '=' << Count << '\n';
  }
}

Options parseOptions(int Argc, char** Argv) {
  if (Argc < 3)
    throw std::runtime_error(
        "usage: gtirb-compare GENERATED REFERENCE [--range LO-HI] "
        "[--temp-dir DIR] [--chunk-mib N] [--txt FILE] [--no-report] "
        "[--keep-temp] [--ignore-names] [--max-console N] [--sample-category NAME] "
        "[--sample-bucket missing|extra|changed]");
  Options Result;
  Result.Generated = fs::absolute(Argv[1]);
  Result.Reference = fs::absolute(Argv[2]);
  for (int I = 3; I < Argc; ++I) {
    const std::string Arg = Argv[I];
    auto NeedValue = [&](const char* Name) -> std::string {
      if (++I >= Argc)
        throw std::runtime_error(std::string("missing value for ") + Name);
      return Argv[I];
    };
    if (Arg == "--range")
      Result.Selected = parseRange(NeedValue("--range"));
    else if (Arg == "--temp-dir")
      Result.TempDir = fs::absolute(NeedValue("--temp-dir"));
    else if (Arg == "--chunk-mib")
      Result.ChunkBytes = static_cast<std::size_t>(parseInteger(NeedValue("--chunk-mib"))) * 1024ULL * 1024ULL;
    else if (Arg == "--txt")
      Result.TextReport = fs::absolute(NeedValue("--txt"));
    else if (Arg == "--max-console")
      Result.MaxConsole = static_cast<std::size_t>(parseInteger(NeedValue("--max-console")));
    else if (Arg == "--sample-category") {
      const std::string Name = NeedValue("--sample-category");
      auto It = std::find(CategoryNames.begin(), CategoryNames.end(), Name);
      if (It == CategoryNames.end())
        throw std::runtime_error("unknown sample category: " + Name);
      Result.SampleCategory = static_cast<uint8_t>(It - CategoryNames.begin());
    }
    else if (Arg == "--sample-bucket") {
      const std::string Name = NeedValue("--sample-bucket");
      if (Name != "missing" && Name != "extra" && Name != "changed")
        throw std::runtime_error("unknown sample bucket: " + Name);
      Result.SampleBucket = Name;
    }
    else if (Arg == "--keep-temp")
      Result.KeepTemp = true;
    else if (Arg == "--no-report")
      Result.NoReport = true;
    else if (Arg == "--ignore-names")
      Result.IgnoreNames = true;
    else if (Arg == "-j" || Arg == "--jobs")
      (void)NeedValue(Arg.c_str()); // Accepted for CLI compatibility; loading stays sequential.
    else
      throw std::runtime_error("unknown argument: " + Arg);
  }
  if (Result.ChunkBytes < 16ULL * 1024ULL * 1024ULL)
    throw std::runtime_error("--chunk-mib must be at least 16");
  return Result;
}

fs::path makeTempRoot(const Options& Opt) {
  fs::path Base = Opt.TempDir.empty() ? Opt.Generated.parent_path() : Opt.TempDir;
  fs::create_directories(Base);
#ifdef _WIN32
  const auto Pid = static_cast<uint64_t>(GetCurrentProcessId());
#else
  const uint64_t Pid = 0;
#endif
  const auto Ticks = std::chrono::high_resolution_clock::now().time_since_epoch().count();
  fs::path Root = Base / (".gtirb-compare." + std::to_string(Pid) + "." +
                          std::to_string(Ticks));
  fs::create_directory(Root);
  return Root;
}

} // namespace

int main(int Argc, char** Argv) {
  fs::path TempRoot;
  try {
    const Options Opt = parseOptions(Argc, Argv);
    TempRoot = makeTempRoot(Opt);
    std::cout << "gtirb-compare: temp directory: " << TempRoot.string() << '\n';

    ChunkWriter Generated(TempRoot, "generated", Opt.ChunkBytes);
    ChunkWriter GeneratedCandidates(TempRoot, "generated.coalesced", Opt.ChunkBytes);
    collectFile(Opt.Generated, Opt.Selected, Generated, GeneratedCandidates,
                TempRoot, "generated", Opt.IgnoreNames);

    ChunkWriter Reference(TempRoot, "reference", Opt.ChunkBytes);
    ChunkWriter ReferenceCandidates(TempRoot, "reference.coalesced", Opt.ChunkBytes);
    collectFile(Opt.Reference, Opt.Selected, Reference, ReferenceCandidates,
                TempRoot, "reference", Opt.IgnoreNames);

    std::cout << "gtirb-compare: comparing sorted streams\n";
    const Comparison Result = compareChunks(Generated.paths(), Reference.paths(),
                                            Opt.MaxConsole, Opt.SampleCategory,
                                            Opt.SampleBucket, Opt.IgnoreNames);
    printSummary(std::cout, Result);
    for (const std::string& Sample : Result.Samples)
      std::cout << "  " << Sample << '\n';

    if (!Opt.NoReport) {
      fs::path Report = Opt.TextReport.value_or(
          Opt.Generated.parent_path() /
          (Opt.Generated.stem().string() + "_check_gtirb_against.txt"));
      std::ofstream Out(Report, std::ios::trunc);
      if (!Out)
        throw std::runtime_error("cannot create report: " + Report.string());
      Out << "generated: " << Opt.Generated.string() << '\n'
          << "reference: " << Opt.Reference.string() << '\n';
      if (Opt.IgnoreNames)
        Out << "mode: ignore-names (symbol address/size/type; resolved symexpr values)\n";
      if (Opt.Selected)
        Out << "range: " << hexAddress(Opt.Selected->Low) << '-'
            << hexAddress(Opt.Selected->High) << '\n';
      Out << "summary:\n";
      printSummary(Out, Result);
      Out << "samples:\n";
      for (const std::string& Sample : Result.Samples)
        Out << Sample << '\n';
      std::cout << "gtirb-compare: report: " << Report.string() << '\n';
    }

    if (Opt.KeepTemp) {
      std::cout << "gtirb-compare: kept temp directory: " << TempRoot.string() << '\n';
    } else {
      std::error_code Error;
      fs::remove_all(TempRoot, Error);
      if (Error)
        std::cerr << "gtirb-compare: warning: cannot remove temp directory: "
                  << Error.message() << '\n';
      TempRoot.clear();
    }
    return differenceCount(Result) == 0 ? 0 : 2;
  } catch (const std::exception& Error) {
    std::cerr << "gtirb-compare: error: " << Error.what() << '\n';
    if (!TempRoot.empty())
      std::cerr << "gtirb-compare: temporary files kept at: " << TempRoot.string() << '\n';
    return 1;
  }
}
