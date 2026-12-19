// Joern 脚本：从 CPG 导出崩溃栈对齐用的精简源码索引（TSV，Python 侧易解析）。
//
// 用法：
//   joern --script /align/joern_index.sc \
//     --param cpg=/work/cpg/<key> --param outdir=/work/idx --param key=<key>
//
// 输出（<outdir> 下，文件名带 key 前缀）：
//   <key>.files.tsv    : <file>
//   <key>.methods.tsv  : <name>\t<file>\t<line_start>\t<line_end>   （仅非 external 方法）
//   <key>.calls.tsv    : <caller_file>\t<caller_name>\t<callee_name>\t<call_line> （每个方法内 callee 去重，取最小行号）
//   <key>.pointercalls.tsv : <caller_file>\t<caller_name>\t<call_line>\t<callee_expr>
//                            （<operator>.pointerCall 的接收者表达式，如 clazz->init_face）
import io.joern.joerncli.CpgBasedTool
import java.io.PrintWriter

@main def main(cpg: String = "", outdir: String = "", key: String = "cpg"): Unit = {
  val graph = CpgBasedTool.loadFromFile(cpg)
  val filesPw = new PrintWriter(s"$outdir/$key.files.tsv")
  val methodsPw = new PrintWriter(s"$outdir/$key.methods.tsv")
  val callsPw = new PrintWriter(s"$outdir/$key.calls.tsv")
  val pointerCallsPw = new PrintWriter(s"$outdir/$key.pointercalls.tsv")

  def cleanCode(value: String): String =
    if (value == null) "" else value.replaceAll("\\s+", " ").trim

  try {
    graph.file.name.foreach(f => filesPw.println(f))
    graph.method.filterNot(_.isExternal).foreach { m =>
      val name = m.name
      val file = m.filename
      val line = m.lineNumber.getOrElse(0)
      val lineEnd = m.lineNumberEnd.getOrElse(0)
      methodsPw.println(s"$name\t$file\t$line\t$lineEnd")
      val seen = scala.collection.mutable.LinkedHashMap.empty[String, Int]
      val ptrSeen = scala.collection.mutable.LinkedHashMap.empty[String, Int]
      m.call.foreach { c =>
        val callee = c.name
        if (callee != null && callee.nonEmpty) {
          val ln = c.lineNumber.getOrElse(0)
          seen.get(callee) match {
            case Some(prev) => if (ln > 0 && (prev <= 0 || ln < prev)) seen(callee) = ln
            case None       => seen(callee) = ln
          }
          if (callee == "<operator>.pointerCall") {
            val expr = cleanCode(c.receiver.l.headOption.map(_.code).getOrElse(""))
            if (expr.nonEmpty && !expr.contains("\t")) {
              ptrSeen.get(expr) match {
                case Some(prev) => if (ln > 0 && (prev <= 0 || ln < prev)) ptrSeen(expr) = ln
                case None       => ptrSeen(expr) = ln
              }
            }
          }
        }
      }
      seen.foreach { case (callee, ln) =>
        callsPw.println(s"$file\t$name\t$callee\t$ln")
      }
      ptrSeen.foreach { case (expr, ln) =>
        pointerCallsPw.println(s"$file\t$name\t$ln\t$expr")
      }
    }
  } finally {
    filesPw.close()
    methodsPw.close()
    callsPw.close()
    pointerCallsPw.close()
  }
  println(s"JOERN_INDEX_OK $key")
}
